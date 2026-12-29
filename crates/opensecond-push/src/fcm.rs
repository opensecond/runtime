//! Firebase Cloud Messaging (`FCM`) HTTP v1 codecs, `OAuth2` token-exchange helpers, response
//! classification, and [`FcmClient`].
//!
//! Pure functions build `application/x-www-form-urlencoded` `OAuth2` JWT-bearer requests, parse
//! token responses into [`CachedToken`], build FCM v1 message requests, and classify responses
//! into [`Delivery`].

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use form_urlencoded::Serializer;
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::error::PushError;
use crate::http::{HttpMethod, HttpRequest, HttpResponse, PushHttpTransport};
use crate::jwt::{
    CachedToken, FCM_DEFAULT_TOKEN_LIFETIME_SECS, FCM_TOKEN_RENEW_BEFORE_EXPIRY_SECS,
    JWT_BEARER_GRANT_TYPE, JwtSigner, assemble_jwt, build_fcm_jwt_input,
};
use crate::keys::{DEFAULT_FCM_TOKEN_URI, FcmServiceAccount, validate_endpoint_url};
use crate::types::{Alert, Delivery, FcmToken};

/// Default base URL for FCM HTTP v1 message delivery.
pub const DEFAULT_FCM_SEND_BASE: &str = "https://fcm.googleapis.com";

/// Maximum error body characters retained inside [`Delivery::Failed`].
const MAX_ERROR_BODY_CHARS: usize = 300;

/// Endpoints for `OAuth2` token exchange and FCM HTTP v1 message delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FcmEndpoints {
    /// `OAuth2` token endpoint (also used as the assertion `aud` claim).
    pub token_uri: String,
    /// Base URL for FCM HTTP v1; messages go to `<send_base>/v1/projects/<project>/messages:send`.
    pub send_base: String,
}

impl Default for FcmEndpoints {
    fn default() -> Self {
        Self {
            token_uri: DEFAULT_FCM_TOKEN_URI.to_owned(),
            send_base: DEFAULT_FCM_SEND_BASE.to_owned(),
        }
    }
}

impl FcmEndpoints {
    /// Builds endpoints from `account.token_uri()` and [`DEFAULT_FCM_SEND_BASE`].
    #[must_use]
    pub fn from_account(account: &FcmServiceAccount) -> Self {
        Self {
            token_uri: account.token_uri().to_owned(),
            send_base: DEFAULT_FCM_SEND_BASE.to_owned(),
        }
    }

    /// Returns the full `messages:send` endpoint URL for `project_id`.
    #[must_use]
    pub fn send_url(&self, project_id: &str) -> String {
        format!(
            "{}/v1/projects/{project_id}/messages:send",
            self.send_base.trim_end_matches('/')
        )
    }
}

/// Builds the `application/x-www-form-urlencoded` `OAuth2` JWT-bearer token-exchange request.
///
/// # Errors
///
/// Returns [`PushError`] if `token_uri` fails endpoint URL validation or `assertion_jwt` is
/// empty/contains invalid characters.
pub fn build_token_exchange_request(
    token_uri: &str,
    assertion_jwt: &str,
) -> Result<HttpRequest, PushError> {
    validate_endpoint_url("token_uri", token_uri)?;
    if assertion_jwt.is_empty() || !assertion_jwt.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(PushError::Protocol(
            "OAuth2 assertion JWT must be non-empty visible ASCII".to_owned(),
        ));
    }
    let body = Serializer::new(String::new())
        .append_pair("grant_type", JWT_BEARER_GRANT_TYPE)
        .append_pair("assertion", assertion_jwt)
        .finish();
    Ok(HttpRequest {
        method: HttpMethod::Post,
        url: token_uri.to_owned(),
        headers: vec![(
            "content-type".to_owned(),
            "application/x-www-form-urlencoded".to_owned(),
        )],
        body: Some(body),
    })
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    #[serde(default)]
    access_token: String,
    expires_in: Option<i64>,
}

/// Parses an `OAuth2` token-exchange HTTP response into a [`CachedToken`].
///
/// When `expires_in` is absent or non-positive, [`FCM_DEFAULT_TOKEN_LIFETIME_SECS`] (3600 s) is
/// used. The returned token proactively refreshes [`FCM_TOKEN_RENEW_BEFORE_EXPIRY_SECS`] (300 s)
/// before expiry.
///
/// # Errors
///
/// Returns [`PushError::Protocol`] when the response status is non-2xx, JSON decoding fails, or
/// `access_token` is empty or contains invalid header bytes.
pub fn parse_token_exchange_response(
    response: &HttpResponse,
    now_unix_secs: u64,
    scope_key: Option<&str>,
) -> Result<CachedToken, PushError> {
    if !response.is_success() {
        let body = response.body_text();
        let snippet = truncate_chars(body.trim(), MAX_ERROR_BODY_CHARS);
        return Err(PushError::Protocol(if snippet.is_empty() {
            format!("OAuth2 token endpoint answered {}", response.status)
        } else {
            format!(
                "OAuth2 token endpoint answered {}: {snippet}",
                response.status
            )
        }));
    }
    let mut parsed: OAuthTokenResponse = serde_json::from_slice(&response.body)
        .map_err(|_| PushError::Protocol("invalid OAuth2 token response JSON".to_owned()))?;
    let access_token = Zeroizing::new(std::mem::take(&mut parsed.access_token));
    if access_token.is_empty() || !access_token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(PushError::Protocol(
            "OAuth2 token response missing valid access_token".to_owned(),
        ));
    }
    let lifetime_secs = parsed
        .expires_in
        .and_then(|secs| u64::try_from(secs).ok())
        .filter(|secs| *secs > 0)
        .unwrap_or(FCM_DEFAULT_TOKEN_LIFETIME_SECS);
    let mut cached = CachedToken::new(
        access_token.as_str(),
        now_unix_secs,
        lifetime_secs,
        FCM_TOKEN_RENEW_BEFORE_EXPIRY_SECS,
    );
    if let Some(key) = scope_key {
        cached = cached.with_scope_key(key);
    }
    Ok(cached)
}

/// Builds the JSON payload for an FCM HTTP v1 message.
///
/// String `data` fields are stored in a [`BTreeMap`] for deterministic JSON output.
#[must_use]
pub fn build_message_payload(token: &FcmToken, alert: &Alert) -> Value {
    let mut data: BTreeMap<String, String> = alert.data().clone();
    data.insert("priority".to_owned(), alert.priority().as_str().to_owned());
    if let Some(subtitle) = alert.subtitle() {
        data.insert("subtitle".to_owned(), subtitle.to_owned());
    }
    if let Some(deep_link) = alert.deep_link() {
        data.insert("link".to_owned(), deep_link.to_owned());
    }
    if let Some(thread_id) = alert.thread_id() {
        data.insert("thread".to_owned(), thread_id.to_owned());
        data.insert("group".to_owned(), thread_id.to_owned());
    }
    if let Some(collapse_id) = alert.collapse_id() {
        data.insert("collapse_id".to_owned(), collapse_id.to_owned());
    }

    let mut android_notification = json!({
        "notification_priority": alert.priority().fcm_notification_priority(),
    });
    if let Some(thread_id) = alert.thread_id() {
        android_notification["tag"] = json!(thread_id);
    }
    if let Some(sound) = alert.sound() {
        android_notification["sound"] = json!(sound);
    }
    if let Some(badge) = alert.badge() {
        android_notification["notification_count"] = json!(badge);
    }

    let mut android = json!({
        "priority": alert.priority().fcm_priority(),
        "notification": android_notification,
    });
    if let Some(collapse_id) = alert.collapse_id() {
        android["collapse_key"] = json!(collapse_id);
    }

    json!({
        "message": {
            "token": token.as_str(),
            "notification": {
                "title": alert.title(),
                "body": alert.body(),
            },
            "data": data,
            "android": android,
        }
    })
}

/// Builds an FCM HTTP v1 `messages:send` request authenticated with a bearer access token.
///
/// # Errors
///
/// Returns [`PushError`] if `send_url` fails URL validation, `access_token` contains invalid
/// header characters, or JSON serialization fails.
pub fn build_message_request(
    send_url: &str,
    access_token: &str,
    token: &FcmToken,
    alert: &Alert,
) -> Result<HttpRequest, PushError> {
    validate_endpoint_url("send_url", send_url)?;
    if access_token.is_empty() || !access_token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(PushError::Protocol(
            "FCM access token must be non-empty visible ASCII".to_owned(),
        ));
    }
    let body = serde_json::to_string(&build_message_payload(token, alert)).map_err(|err| {
        PushError::Protocol(format!("failed to encode FCM message payload: {err}"))
    })?;
    Ok(HttpRequest {
        method: HttpMethod::Post,
        url: send_url.to_owned(),
        headers: vec![
            ("authorization".to_owned(), format!("Bearer {access_token}")),
            ("content-type".to_owned(), "application/json".to_owned()),
        ],
        body: Some(body),
    })
}

#[derive(Deserialize)]
struct FcmErrorEnvelope {
    error: Option<FcmErrorBody>,
}

#[derive(Deserialize)]
struct FcmErrorBody {
    status: Option<String>,
    #[serde(default)]
    message: String,
    #[serde(default)]
    details: Vec<FcmErrorDetail>,
}

#[derive(Deserialize)]
struct FcmErrorDetail {
    #[serde(rename = "errorCode")]
    error_code: Option<String>,
}

/// Classifies an FCM HTTP v1 response into [`Delivery`].
///
/// Returns [`Delivery::Gone`] for:
/// - `UNREGISTERED` (in `error.status` or `error.details[].errorCode`)
/// - `SENDER_ID_MISMATCH` (in `error.status` or `error.details[].errorCode`)
/// - `INVALID_ARGUMENT` when the error message specifically indicates an invalid registration
///   token (so malformed non-token payload errors remain [`Delivery::Failed`]).
#[must_use]
pub fn classify_fcm_response(response: &HttpResponse) -> Delivery {
    if response.is_success() {
        return Delivery::Delivered;
    }
    if let Ok(envelope) = serde_json::from_slice::<FcmErrorEnvelope>(&response.body)
        && let Some(err) = envelope.error
    {
        let status_code = err.status.as_deref().unwrap_or("");
        let has_detail = |target: &str| {
            err.details
                .iter()
                .any(|detail| detail.error_code.as_deref() == Some(target))
        };
        if status_code == "UNREGISTERED"
            || has_detail("UNREGISTERED")
            || status_code == "SENDER_ID_MISMATCH"
            || has_detail("SENDER_ID_MISMATCH")
        {
            return Delivery::Gone;
        }
        if status_code == "INVALID_ARGUMENT" {
            let lower = err.message.to_ascii_lowercase();
            if lower.contains("registration token") || lower.contains("not a valid fcm") {
                return Delivery::Gone;
            }
        }
        let detail_summary = if err.message.is_empty() {
            status_code.to_owned()
        } else if status_code.is_empty() {
            err.message
        } else {
            format!("{status_code}: {}", err.message)
        };
        let snippet = truncate_chars(detail_summary.trim(), MAX_ERROR_BODY_CHARS);
        return if snippet.is_empty() {
            Delivery::Failed(format!("FCM {}", response.status))
        } else {
            Delivery::Failed(format!("FCM {}: {snippet}", response.status))
        };
    }
    let body = response.body_text();
    let snippet = truncate_chars(body.trim(), MAX_ERROR_BODY_CHARS);
    if snippet.is_empty() {
        Delivery::Failed(format!("FCM {}", response.status))
    } else {
        Delivery::Failed(format!("FCM {}: {snippet}", response.status))
    }
}

/// High-level FCM HTTP v1 client over a pluggable [`PushHttpTransport`] and [`JwtSigner`].
///
/// Exchanges a signed `RS256` `JWT`-bearer assertion for an `OAuth2` access token, caches it until
/// 5 minutes before expiry using explicit `now_unix_secs` timestamps, and invalidates it on `401`
/// responses.
#[derive(Debug)]
pub struct FcmClient<T, S> {
    account: FcmServiceAccount,
    endpoints: FcmEndpoints,
    transport: T,
    signer: S,
    cached_token: Mutex<Option<CachedToken>>,
}

impl<T, S> FcmClient<T, S> {
    /// Creates a new [`FcmClient`] using `account.token_uri()` and [`DEFAULT_FCM_SEND_BASE`].
    #[must_use]
    pub fn new(account: FcmServiceAccount, transport: T, signer: S) -> Self {
        let endpoints = FcmEndpoints::from_account(&account);
        Self::with_endpoints(account, endpoints, transport, signer)
    }

    /// Creates a new [`FcmClient`] with explicit [`FcmEndpoints`] (useful for testing or custom
    /// gateways).
    #[must_use]
    pub const fn with_endpoints(
        account: FcmServiceAccount,
        endpoints: FcmEndpoints,
        transport: T,
        signer: S,
    ) -> Self {
        Self {
            account,
            endpoints,
            transport,
            signer,
            cached_token: Mutex::new(None),
        }
    }

    /// Returns a reference to the service-account credentials.
    #[must_use]
    pub const fn account(&self) -> &FcmServiceAccount {
        &self.account
    }

    /// Returns a reference to the configured endpoints.
    #[must_use]
    pub const fn endpoints(&self) -> &FcmEndpoints {
        &self.endpoints
    }

    /// Returns a reference to the underlying transport.
    #[must_use]
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    /// Drops the cached `OAuth2` access token so the next send performs a fresh exchange.
    pub fn invalidate_token(&self) {
        *lock(&self.cached_token) = None;
    }
}

impl<T, S> FcmClient<T, S>
where
    T: PushHttpTransport,
    S: JwtSigner,
{
    /// Returns a cached `OAuth2` access token if fresh at `now_unix_secs`, or exchanges a newly
    /// signed `RS256` assertion at `endpoints.token_uri`.
    ///
    /// # Errors
    ///
    /// Returns [`PushError`] on signing, request building, transport, or token-response errors.
    pub async fn access_token(&self, now_unix_secs: u64) -> Result<Zeroizing<String>, PushError> {
        let scope = self.account.client_email();
        if let Some(cached) = lock(&self.cached_token).as_ref()
            && let Some(token) = cached.token_if_fresh_for(scope, now_unix_secs)
        {
            return Ok(Zeroizing::new(token.to_owned()));
        }
        let signing_input = build_fcm_jwt_input(&self.account, now_unix_secs)?;
        let signature = self
            .signer
            .sign_rs256(self.account.private_key_der(), signing_input.as_bytes())?;
        let assertion = assemble_jwt(&signing_input, &signature)?;
        let exchange_req = build_token_exchange_request(&self.endpoints.token_uri, &assertion)?;
        let response = self.transport.send(exchange_req).await?;
        let cached = parse_token_exchange_response(&response, now_unix_secs, Some(scope))?;
        let token = cached
            .token_if_fresh(now_unix_secs)
            .ok_or_else(|| {
                PushError::Protocol("freshly parsed access token is not valid".to_owned())
            })?
            .to_owned();
        *lock(&self.cached_token) = Some(cached);
        Ok(Zeroizing::new(token))
    }

    /// Sends an alert to `token` via FCM HTTP v1 using explicit time `now_unix_secs`.
    ///
    /// On a `401 Unauthorized` response, the cached `OAuth2` access token is invalidated so the
    /// next call exchanges a new one.
    ///
    /// # Errors
    ///
    /// Returns [`PushError`] on token exchange, request encoding, or transport failure.
    pub async fn send_alert(
        &self,
        token: &FcmToken,
        alert: &Alert,
        now_unix_secs: u64,
    ) -> Result<Delivery, PushError> {
        let bearer = self.access_token(now_unix_secs).await?;
        let send_url = self.endpoints.send_url(self.account.project_id());
        let request = build_message_request(&send_url, &bearer, token, alert)?;
        let response = self.transport.send(request).await?;
        if response.status == 401 {
            self.invalidate_token();
        }
        Ok(classify_fcm_response(&response))
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> &str {
    match text.char_indices().nth(max_chars) {
        Some((idx, _)) => &text[..idx],
        None => text,
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
