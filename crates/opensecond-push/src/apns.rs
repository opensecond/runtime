//! Apple Push Notification service (`APNs`) `HTTP/2` codecs, response classification, and
//! [`ApnsClient`].
//!
//! Pure functions build alert and live-activity requests and classify Apple responses into
//! [`Delivery`]. [`ApnsClient`] layers explicit-timestamp `JWT` caching (50-minute rotation
//! window) over any [`PushHttpTransport`] and [`JwtSigner`].

use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::error::PushError;
use crate::http::{HttpMethod, HttpRequest, HttpResponse, PushHttpTransport};
use crate::jwt::{
    APNS_JWT_MAX_AGE_SECS, APNS_JWT_RENEW_BEFORE_EXPIRY_SECS, CachedToken, JwtSigner, assemble_jwt,
    build_apns_jwt_input,
};
use crate::keys::{ApnsCredentials, LIVE_ACTIVITY_TOPIC_SUFFIX};
use crate::types::{
    Alert, ApnsDevice, ApnsEnv, Delivery, LIVE_ACTIVITY_END_KEPT_SECS, LIVE_ACTIVITY_STALE_SECS,
    LiveActivityEvent, LiveActivityPayload, LiveActivityToken,
};

/// Apple's sandbox `APNs` gateway for development builds.
pub const APNS_SANDBOX_HOST: &str = "https://api.sandbox.push.apple.com";

/// Apple's production `APNs` gateway for release builds.
pub const APNS_PRODUCTION_HOST: &str = "https://api.push.apple.com";

/// Maximum error body characters retained inside [`Delivery::Failed`].
const MAX_ERROR_BODY_CHARS: usize = 300;

/// Returns the `APNs` gateway host URL for `env`.
#[must_use]
pub const fn apns_host(env: ApnsEnv) -> &'static str {
    match env {
        ApnsEnv::Sandbox => APNS_SANDBOX_HOST,
        ApnsEnv::Production => APNS_PRODUCTION_HOST,
    }
}

/// Builds the JSON payload for an `APNs` alert notification.
///
/// The reserved top-level `"aps"` key is always built from typed alert fields and is never
/// overwritten by entries in [`Alert::data`].
#[must_use]
pub fn build_alert_payload(alert: &Alert) -> Value {
    let mut alert_obj = json!({
        "title": alert.title(),
        "body": alert.body(),
    });
    if let Some(subtitle) = alert.subtitle() {
        alert_obj["subtitle"] = json!(subtitle);
    }

    let mut aps = json!({
        "alert": alert_obj,
        "interruption-level": alert.priority().apns_interruption_level(),
    });
    if let Some(thread_id) = alert.thread_id() {
        aps["thread-id"] = json!(thread_id);
    }
    if let Some(badge) = alert.badge() {
        aps["badge"] = json!(badge);
    }
    if let Some(sound) = alert.sound() {
        aps["sound"] = json!(sound);
    }
    if let Some(category) = alert.category() {
        aps["category"] = json!(category);
    }
    if alert.mutable_content() {
        aps["mutable-content"] = json!(1);
    }

    let mut root = serde_json::Map::new();
    root.insert("aps".to_owned(), aps);
    if let Some(link) = alert.deep_link() {
        root.insert("link".to_owned(), json!(link));
    }
    for (key, value) in alert.data() {
        if key == "aps" || (key == "link" && alert.deep_link().is_some()) {
            continue;
        }
        root.insert(key.clone(), json!(value));
    }
    Value::Object(root)
}

/// Builds an `APNs` `HTTP/2` `POST /3/device/<token>` request for a standard alert.
///
/// # Errors
///
/// Returns [`PushError::Protocol`] if `bundle_id`, `provider_jwt`, or `collapse_id` contains
/// empty or control/whitespace header characters, or if JSON encoding fails.
pub fn build_alert_request(
    device: &ApnsDevice,
    bundle_id: &str,
    provider_jwt: &str,
    alert: &Alert,
) -> Result<HttpRequest, PushError> {
    validate_header_value("apns-topic", bundle_id)?;
    validate_header_value("authorization", provider_jwt)?;
    if let Some(collapse_id) = alert.collapse_id() {
        validate_header_value("apns-collapse-id", collapse_id)?;
    }

    let mut headers = vec![
        ("authorization".to_owned(), format!("bearer {provider_jwt}")),
        ("apns-topic".to_owned(), bundle_id.to_owned()),
        ("apns-push-type".to_owned(), "alert".to_owned()),
        (
            "apns-priority".to_owned(),
            alert.priority().apns_priority().to_owned(),
        ),
        ("content-type".to_owned(), "application/json".to_owned()),
    ];
    if let Some(collapse_id) = alert.collapse_id() {
        headers.push(("apns-collapse-id".to_owned(), collapse_id.to_owned()));
    }

    let body = serde_json::to_string(&build_alert_payload(alert)).map_err(|err| {
        PushError::Protocol(format!("failed to encode APNs alert payload: {err}"))
    })?;

    Ok(HttpRequest {
        method: HttpMethod::Post,
        url: format!(
            "{}/3/device/{}",
            apns_host(device.env),
            device.token.as_str()
        ),
        headers,
        body: Some(body),
    })
}

/// Builds the JSON payload for an `APNs` live-activity push (`update` or `end`).
#[must_use]
pub fn build_live_activity_payload(payload: &LiveActivityPayload) -> Value {
    let mut aps = json!({
        "timestamp": payload.timestamp_unix_secs,
        "content-state": payload.content_state,
    });
    if let Some(score) = payload.relevance_score {
        aps["relevance-score"] = json!(score);
    }
    match payload.event {
        LiveActivityEvent::Update => {
            aps["event"] = json!("update");
            let stale_date = payload.stale_date_unix_secs.unwrap_or_else(|| {
                payload
                    .timestamp_unix_secs
                    .saturating_add(LIVE_ACTIVITY_STALE_SECS)
            });
            aps["stale-date"] = json!(stale_date);
        }
        LiveActivityEvent::End {
            dismiss_at_unix_secs,
        } => {
            aps["event"] = json!("end");
            if let Some(dismiss_at) = dismiss_at_unix_secs {
                aps["dismissal-date"] = json!(dismiss_at);
            }
        }
    }
    json!({ "aps": aps })
}

/// Builds an `APNs` `HTTP/2` live-activity request targeting an [`ApnsDevice`].
///
/// For live-activity tokens longer than 64 hex digits, use
/// [`build_live_activity_request_for_token`].
///
/// # Errors
///
/// Returns [`PushError::Protocol`] if header validation or JSON encoding fails.
pub fn build_live_activity_request(
    device: &ApnsDevice,
    bundle_id: &str,
    provider_jwt: &str,
    payload: &LiveActivityPayload,
) -> Result<HttpRequest, PushError> {
    build_live_activity_request_raw(
        device.token.as_str(),
        device.env,
        bundle_id,
        provider_jwt,
        payload,
    )
}

/// Builds an `APNs` `HTTP/2` live-activity request targeting a variable-length
/// [`LiveActivityToken`].
///
/// # Errors
///
/// Returns [`PushError::Protocol`] if header validation or JSON encoding fails.
pub fn build_live_activity_request_for_token(
    token: &LiveActivityToken,
    env: ApnsEnv,
    bundle_id: &str,
    provider_jwt: &str,
    payload: &LiveActivityPayload,
) -> Result<HttpRequest, PushError> {
    build_live_activity_request_raw(token.as_str(), env, bundle_id, provider_jwt, payload)
}

fn build_live_activity_request_raw(
    token_hex: &str,
    env: ApnsEnv,
    bundle_id: &str,
    provider_jwt: &str,
    payload: &LiveActivityPayload,
) -> Result<HttpRequest, PushError> {
    validate_header_value("apns-topic", bundle_id)?;
    validate_header_value("authorization", provider_jwt)?;

    let is_end = matches!(payload.event, LiveActivityEvent::End { .. });
    let priority = if payload.urgent || is_end { "10" } else { "5" };
    let default_kept = if is_end {
        LIVE_ACTIVITY_END_KEPT_SECS
    } else {
        LIVE_ACTIVITY_STALE_SECS
    };
    let expiration = payload
        .expiration_unix_secs
        .unwrap_or_else(|| payload.timestamp_unix_secs.saturating_add(default_kept));

    let body = serde_json::to_string(&build_live_activity_payload(payload)).map_err(|err| {
        PushError::Protocol(format!(
            "failed to encode APNs live-activity payload: {err}"
        ))
    })?;

    Ok(HttpRequest {
        method: HttpMethod::Post,
        url: format!("{}/3/device/{token_hex}", apns_host(env)),
        headers: vec![
            ("authorization".to_owned(), format!("bearer {provider_jwt}")),
            (
                "apns-topic".to_owned(),
                format!("{bundle_id}{LIVE_ACTIVITY_TOPIC_SUFFIX}"),
            ),
            ("apns-push-type".to_owned(), "liveactivity".to_owned()),
            ("apns-priority".to_owned(), priority.to_owned()),
            ("apns-expiration".to_owned(), expiration.to_string()),
            ("content-type".to_owned(), "application/json".to_owned()),
        ],
        body: Some(body),
    })
}

/// Minimal `APNs` error response shape.
#[derive(Deserialize)]
struct ApnsErrorBody {
    reason: Option<String>,
}

/// Extracts Apple's structured `reason` code from an `APNs` JSON error body.
fn parse_apns_reason(response: &HttpResponse) -> Option<String> {
    serde_json::from_slice::<ApnsErrorBody>(&response.body)
        .ok()
        .and_then(|parsed| parsed.reason)
}

/// Returns `true` when `APNs` rejected the provider `JWT` as expired (`ExpiredProviderToken`).
#[must_use]
pub fn is_expired_provider_token(response: &HttpResponse) -> bool {
    parse_apns_reason(response).as_deref() == Some("ExpiredProviderToken")
}

/// Classifies an `APNs` HTTP response into [`Delivery`].
///
/// - `200` (any `2xx`) -> [`Delivery::Delivered`]
/// - `410` or structured `reason` of `BadDeviceToken`, `Unregistered`, or
///   `DeviceTokenNotForTopic` -> [`Delivery::Gone`]
/// - Everything else -> [`Delivery::Failed`]
#[must_use]
pub fn classify_apns_response(response: &HttpResponse) -> Delivery {
    if response.is_success() {
        return Delivery::Delivered;
    }
    if response.status == 410 {
        return Delivery::Gone;
    }
    if let Some(reason) = parse_apns_reason(response) {
        if matches!(
            reason.as_str(),
            "BadDeviceToken" | "Unregistered" | "DeviceTokenNotForTopic"
        ) {
            return Delivery::Gone;
        }
        return Delivery::Failed(format!("APNs {}: {reason}", response.status));
    }
    let body = response.body_text();
    let snippet = truncate_chars(body.trim(), MAX_ERROR_BODY_CHARS);
    if snippet.is_empty() {
        Delivery::Failed(format!("APNs {}", response.status))
    } else {
        Delivery::Failed(format!("APNs {}: {snippet}", response.status))
    }
}

/// High-level `APNs` client over a pluggable [`PushHttpTransport`] and [`JwtSigner`].
///
/// Caches the signed `ES256` provider `JWT` for 50 minutes (Apple accepts tokens for 60 minutes)
/// using explicit `now_unix_secs` timestamps. When Apple returns `ExpiredProviderToken`, the
/// cached token is invalidated automatically so the next call mints a fresh one.
#[derive(Debug)]
pub struct ApnsClient<T, S> {
    credentials: ApnsCredentials,
    transport: T,
    signer: S,
    cached_jwt: Mutex<Option<CachedToken>>,
}

impl<T, S> ApnsClient<T, S> {
    /// Creates a new [`ApnsClient`] from validated credentials, a transport, and a signer.
    #[must_use]
    pub const fn new(credentials: ApnsCredentials, transport: T, signer: S) -> Self {
        Self {
            credentials,
            transport,
            signer,
            cached_jwt: Mutex::new(None),
        }
    }

    /// Returns a reference to the configured [`ApnsCredentials`].
    #[must_use]
    pub const fn credentials(&self) -> &ApnsCredentials {
        &self.credentials
    }

    /// Returns a reference to the underlying transport.
    #[must_use]
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    /// Drops the cached provider `JWT`, forcing the next send to sign a fresh token.
    pub fn invalidate_jwt(&self) {
        *lock(&self.cached_jwt) = None;
    }

    fn scope_key(&self) -> String {
        format!(
            "{}:{}",
            self.credentials.team_id(),
            self.credentials.key_id()
        )
    }
}

impl<T, S> ApnsClient<T, S>
where
    T: PushHttpTransport,
    S: JwtSigner,
{
    /// Returns a cached provider `JWT` if fresh at `now_unix_secs`, or signs and caches a new
    /// one with `ES256`.
    ///
    /// # Errors
    ///
    /// Returns [`PushError::Signing`] if input encoding or signing fails.
    pub fn provider_jwt(&self, now_unix_secs: u64) -> Result<Zeroizing<String>, PushError> {
        let scope = self.scope_key();
        if let Some(cached) = lock(&self.cached_jwt).as_ref()
            && let Some(token) = cached.token_if_fresh_for(&scope, now_unix_secs)
        {
            return Ok(Zeroizing::new(token.to_owned()));
        }
        let signing_input = build_apns_jwt_input(
            self.credentials.key_id(),
            self.credentials.team_id(),
            now_unix_secs,
        )?;
        let signature = self
            .signer
            .sign_es256(self.credentials.private_key_der(), signing_input.as_bytes())?;
        let jwt = assemble_jwt(&signing_input, &signature)?;
        let entry = CachedToken::new(
            jwt.as_str(),
            now_unix_secs,
            APNS_JWT_MAX_AGE_SECS,
            APNS_JWT_RENEW_BEFORE_EXPIRY_SECS,
        )
        .with_scope_key(scope);
        *lock(&self.cached_jwt) = Some(entry);
        Ok(jwt)
    }

    /// Sends an alert notification to `device` using explicit time `now_unix_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`PushError`] on signing, request-encoding, or transport failure.
    pub async fn send_alert(
        &self,
        device: &ApnsDevice,
        alert: &Alert,
        now_unix_secs: u64,
    ) -> Result<Delivery, PushError> {
        let jwt = self.provider_jwt(now_unix_secs)?;
        let request = build_alert_request(device, self.credentials.bundle_id(), &jwt, alert)?;
        let response = self.transport.send(request).await?;
        if is_expired_provider_token(&response) {
            self.invalidate_jwt();
        }
        Ok(classify_apns_response(&response))
    }

    /// Sends a live-activity push to `device` using explicit time `now_unix_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`PushError`] on signing, request-encoding, or transport failure.
    pub async fn send_live_activity(
        &self,
        device: &ApnsDevice,
        payload: &LiveActivityPayload,
        now_unix_secs: u64,
    ) -> Result<Delivery, PushError> {
        let jwt = self.provider_jwt(now_unix_secs)?;
        let request =
            build_live_activity_request(device, self.credentials.bundle_id(), &jwt, payload)?;
        let response = self.transport.send(request).await?;
        if is_expired_provider_token(&response) {
            self.invalidate_jwt();
        }
        Ok(classify_apns_response(&response))
    }

    /// Sends a live-activity push to a variable-length [`LiveActivityToken`] using explicit time
    /// `now_unix_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`PushError`] on signing, request-encoding, or transport failure.
    pub async fn send_live_activity_for_token(
        &self,
        token: &LiveActivityToken,
        env: ApnsEnv,
        payload: &LiveActivityPayload,
        now_unix_secs: u64,
    ) -> Result<Delivery, PushError> {
        let jwt = self.provider_jwt(now_unix_secs)?;
        let request = build_live_activity_request_for_token(
            token,
            env,
            self.credentials.bundle_id(),
            &jwt,
            payload,
        )?;
        let response = self.transport.send(request).await?;
        if is_expired_provider_token(&response) {
            self.invalidate_jwt();
        }
        Ok(classify_apns_response(&response))
    }
}

fn validate_header_value(name: &str, value: &str) -> Result<(), PushError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(PushError::Protocol(format!(
            "invalid `{name}` header value"
        )));
    }
    Ok(())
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
