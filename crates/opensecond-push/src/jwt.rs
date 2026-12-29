//! Pure `JWT` signing-input assembly, pluggable [`JwtSigner`], and explicit-timestamp
//! [`CachedToken`] expiry tracking.
//!
//! No cryptographic library or system clock is linked here. Callers supply a [`JwtSigner`]
//! (backed by `ring`, `p256`, `rsa`, an HSM, or a test stub) and pass explicit Unix epoch
//! timestamps (`now_unix_secs: u64`).

use std::fmt;

use data_encoding::BASE64URL_NOPAD;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::error::SigningError;
use crate::keys::FcmServiceAccount;

/// How long an APNs provider `JWT` is reused before rotation (50 minutes; Apple accepts up to
/// 60 minutes).
pub const APNS_JWT_RENEWAL_SECS: u64 = 50 * 60;

/// Maximum APNs provider `JWT` lifetime accepted by Apple (60 minutes).
pub const APNS_JWT_MAX_AGE_SECS: u64 = 60 * 60;

/// Safety margin before APNs `JWT` expiry triggering rotation (10 minutes).
pub const APNS_JWT_RENEW_BEFORE_EXPIRY_SECS: u64 = APNS_JWT_MAX_AGE_SECS - APNS_JWT_RENEWAL_SECS;

/// `OAuth2` scope requested for FCM HTTP v1 delivery.
pub const FCM_MESSAGING_SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";

/// `OAuth2` JWT-bearer grant type (RFC 7523).
pub const JWT_BEARER_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// Lifetime of a signed FCM `OAuth2` assertion `JWT` (60 minutes, Google's maximum).
pub const FCM_ASSERTION_LIFETIME_SECS: u64 = 60 * 60;

/// Default lifetime assumed when an `OAuth2` token response omits `expires_in` (60 minutes).
pub const FCM_DEFAULT_TOKEN_LIFETIME_SECS: u64 = 60 * 60;

/// Safety margin before `OAuth2` access-token expiry triggering refresh (5 minutes).
pub const FCM_TOKEN_RENEW_BEFORE_EXPIRY_SECS: u64 = 5 * 60;

/// Pluggable cryptographic signer producing raw `JWS` signatures for APNs (`ES256`) and FCM
/// (`RS256`).
pub trait JwtSigner: Send + Sync {
    /// Signs `input` using `ECDSA P-256` with `SHA-256` (`JWS` algorithm `ES256`).
    ///
    /// Implementations must return the raw fixed-width `R || S` signature bytes (64 bytes for
    /// `P-256`), not ASN.1 DER.
    ///
    /// # Errors
    ///
    /// Returns [`SigningError`] if the PKCS #8 key is invalid or signing fails.
    fn sign_es256(&self, pkcs8_der: &[u8], input: &[u8]) -> Result<Vec<u8>, SigningError>;

    /// Signs `input` using `RSASSA-PKCS1-v1_5` with `SHA-256` (`JWS` algorithm `RS256`).
    ///
    /// # Errors
    ///
    /// Returns [`SigningError`] if the PKCS #8 key is invalid or signing fails.
    fn sign_rs256(&self, pkcs8_der: &[u8], input: &[u8]) -> Result<Vec<u8>, SigningError>;
}

/// Encodes `bytes` using unpadded URL-safe base64 (`RFC 4648` §5), as required by `JWS`.
#[must_use]
pub fn base64url_encode(bytes: &[u8]) -> String {
    BASE64URL_NOPAD.encode(bytes)
}

/// Encodes a `JWT` header and claims object into the compact `JWS` signing input
/// `<base64url(header)>.<base64url(claims)>`.
///
/// # Errors
///
/// Returns [`SigningError::Serialization`] if either value cannot be serialized to JSON.
pub fn encode_jwt_signing_input(header: &Value, claims: &Value) -> Result<String, SigningError> {
    let header_bytes =
        serde_json::to_vec(header).map_err(|err| SigningError::Serialization(err.to_string()))?;
    let claims_bytes =
        serde_json::to_vec(claims).map_err(|err| SigningError::Serialization(err.to_string()))?;
    Ok(format!(
        "{}.{}",
        base64url_encode(&header_bytes),
        base64url_encode(&claims_bytes)
    ))
}

/// Builds the APNs `ES256` provider-token `JWT` signing input.
///
/// Header: `{"alg":"ES256","kid":"<key_id>"}`.
/// Claims: `{"iss":"<team_id>","iat":<issued_at_unix_secs>}`.
///
/// # Errors
///
/// Returns [`SigningError`] if `key_id` or `team_id` is empty or serialization fails.
pub fn build_apns_jwt_input(
    key_id: &str,
    team_id: &str,
    issued_at_unix_secs: u64,
) -> Result<String, SigningError> {
    if key_id.is_empty() || team_id.is_empty() {
        return Err(SigningError::InvalidInput(
            "APNs key_id and team_id must not be empty",
        ));
    }
    let header = json!({
        "alg": "ES256",
        "kid": key_id,
    });
    let claims = json!({
        "iss": team_id,
        "iat": issued_at_unix_secs,
    });
    encode_jwt_signing_input(&header, &claims)
}

/// Builds the FCM `OAuth2` `RS256` `JWT`-bearer assertion signing input.
///
/// Header: `{"alg":"RS256","typ":"JWT"}` (with `"kid"` when `private_key_id` is present).
/// Claims: `{"iss":<client_email>,"scope":<FCM_MESSAGING_SCOPE>,"aud":<token_uri>,"iat":<now>,"exp":<now+3600>}`.
///
/// # Errors
///
/// Returns [`SigningError`] if JSON serialization fails.
pub fn build_fcm_jwt_input(
    account: &FcmServiceAccount,
    issued_at_unix_secs: u64,
) -> Result<String, SigningError> {
    let mut header = json!({
        "alg": "RS256",
        "typ": "JWT",
    });
    if let Some(kid) = account.private_key_id() {
        header["kid"] = json!(kid);
    }
    let claims = json!({
        "iss": account.client_email(),
        "scope": FCM_MESSAGING_SCOPE,
        "aud": account.token_uri(),
        "iat": issued_at_unix_secs,
        "exp": issued_at_unix_secs.saturating_add(FCM_ASSERTION_LIFETIME_SECS),
    });
    encode_jwt_signing_input(&header, &claims)
}

/// Appends a base64url-encoded raw signature to a compact `JWS` signing input.
///
/// The resulting compact `JWT` is wrapped in [`Zeroizing<String>`] so bearer credentials are
/// wiped on drop.
///
/// # Errors
///
/// Returns [`SigningError::InvalidInput`] if `signing_input` is not `<part>.<part>`, or
/// [`SigningError::InvalidSignature`] if `signature` is empty.
pub fn assemble_jwt(
    signing_input: &str,
    signature: &[u8],
) -> Result<Zeroizing<String>, SigningError> {
    let mut parts = signing_input.split('.');
    let valid_input = matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(h), Some(p), None) if !h.is_empty() && !p.is_empty()
    );
    if !valid_input {
        return Err(SigningError::InvalidInput(
            "signing input must be two non-empty base64url segments separated by '.'",
        ));
    }
    if signature.is_empty() {
        return Err(SigningError::InvalidSignature(
            "signature bytes must not be empty",
        ));
    }
    Ok(Zeroizing::new(format!(
        "{signing_input}.{}",
        base64url_encode(signature)
    )))
}

/// Explicit-timestamp cache entry for an APNs provider `JWT` or an FCM `OAuth2` access token.
///
/// Tracks both hard expiry (`expires_at_unix_secs`) and proactive refresh threshold
/// (`refresh_at_unix_secs`). If `now_unix_secs` jumps backwards before `issued_at_unix_secs`,
/// the token is treated as stale so clock rollbacks never pin a credential indefinitely.
///
/// `Debug` redacts the token value unconditionally.
#[derive(Clone, PartialEq, Eq)]
pub struct CachedToken {
    token: Zeroizing<String>,
    issued_at_unix_secs: u64,
    expires_at_unix_secs: u64,
    refresh_at_unix_secs: u64,
    scope_key: Option<String>,
}

impl CachedToken {
    /// Creates a cached token using saturating timestamp arithmetic.
    ///
    /// `refresh_at_unix_secs` is clamped to `[issued_at_unix_secs, expires_at_unix_secs]`.
    #[must_use]
    pub fn new(
        token: impl Into<String>,
        issued_at_unix_secs: u64,
        lifetime_secs: u64,
        renew_before_expiry_secs: u64,
    ) -> Self {
        let expires_at_unix_secs = issued_at_unix_secs.saturating_add(lifetime_secs);
        let refresh_at_unix_secs = expires_at_unix_secs
            .saturating_sub(renew_before_expiry_secs)
            .max(issued_at_unix_secs);
        Self {
            token: Zeroizing::new(token.into()),
            issued_at_unix_secs,
            expires_at_unix_secs,
            refresh_at_unix_secs,
            scope_key: None,
        }
    }

    /// Binds this cached token to a credential identity (for example, `client_email` or
    /// `team_id:key_id`) so rotating credentials invalidates reuse immediately.
    #[must_use]
    pub fn with_scope_key(mut self, scope_key: impl Into<String>) -> Self {
        self.scope_key = Some(scope_key.into());
        self
    }

    /// Returns `true` when `issued_at <= now < refresh_at`.
    #[must_use]
    pub const fn is_fresh(&self, now_unix_secs: u64) -> bool {
        now_unix_secs >= self.issued_at_unix_secs && now_unix_secs < self.refresh_at_unix_secs
    }

    /// Returns `true` when the token matches `scope_key` and is fresh at `now_unix_secs`.
    #[must_use]
    pub fn is_fresh_for(&self, scope_key: &str, now_unix_secs: u64) -> bool {
        self.scope_key.as_deref() == Some(scope_key) && self.is_fresh(now_unix_secs)
    }

    /// Returns `true` once `now_unix_secs` has reached or passed `expires_at_unix_secs`.
    #[must_use]
    pub const fn is_expired(&self, now_unix_secs: u64) -> bool {
        now_unix_secs >= self.expires_at_unix_secs
    }

    /// Returns the cached token string if it is still fresh at `now_unix_secs`.
    #[must_use]
    pub fn token_if_fresh(&self, now_unix_secs: u64) -> Option<&str> {
        self.is_fresh(now_unix_secs).then_some(self.token.as_str())
    }

    /// Returns the cached token string if it matches `scope_key` and is fresh at
    /// `now_unix_secs`.
    #[must_use]
    pub fn token_if_fresh_for(&self, scope_key: &str, now_unix_secs: u64) -> Option<&str> {
        self.is_fresh_for(scope_key, now_unix_secs)
            .then_some(self.token.as_str())
    }

    /// Returns the issuance timestamp (Unix epoch seconds).
    #[must_use]
    pub const fn issued_at_unix_secs(&self) -> u64 {
        self.issued_at_unix_secs
    }

    /// Returns the hard expiry timestamp (Unix epoch seconds).
    #[must_use]
    pub const fn expires_at_unix_secs(&self) -> u64 {
        self.expires_at_unix_secs
    }

    /// Returns the proactive refresh timestamp (Unix epoch seconds).
    #[must_use]
    pub const fn refresh_at_unix_secs(&self) -> u64 {
        self.refresh_at_unix_secs
    }

    /// Returns the optional credential scope key.
    #[must_use]
    pub fn scope_key(&self) -> Option<&str> {
        self.scope_key.as_deref()
    }
}

impl fmt::Debug for CachedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedToken")
            .field("token", &"<redacted>")
            .field("issued_at_unix_secs", &self.issued_at_unix_secs)
            .field("expires_at_unix_secs", &self.expires_at_unix_secs)
            .field("refresh_at_unix_secs", &self.refresh_at_unix_secs)
            .field("scope_key", &self.scope_key)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_encoding::BASE64;

    #[test]
    fn apns_jwt_input_and_assembly_decode_cleanly() {
        let input = build_apns_jwt_input("KEY1234567", "TEAM123456", 1_700_000_000).unwrap();
        let (hdr, claims) = input.split_once('.').unwrap();
        let hdr_json: Value =
            serde_json::from_slice(&BASE64URL_NOPAD.decode(hdr.as_bytes()).unwrap()).unwrap();
        let claims_json: Value =
            serde_json::from_slice(&BASE64URL_NOPAD.decode(claims.as_bytes()).unwrap()).unwrap();
        assert_eq!(hdr_json, json!({"alg": "ES256", "kid": "KEY1234567"}));
        assert_eq!(
            claims_json,
            json!({"iss": "TEAM123456", "iat": 1_700_000_000})
        );

        let jwt = assemble_jwt(&input, &[0xAB; 64]).unwrap();
        assert_eq!(jwt.split('.').count(), 3);
        assert!(assemble_jwt("no-dot", &[1, 2]).is_err());
        assert!(assemble_jwt(&input, &[]).is_err());
    }

    #[test]
    fn fcm_jwt_input_includes_scope_aud_exp_and_optional_kid() {
        let pem = format!(
            "{}\n{}\n{}\n",
            crate::keys::PEM_PRIVATE_KEY_BEGIN,
            BASE64.encode(b"fake-rsa-der"),
            crate::keys::PEM_PRIVATE_KEY_END,
        );
        let account = FcmServiceAccount::from_pem(
            "demo-proj",
            "push@example.com",
            Some("kid-42".to_owned()),
            "https://oauth2.googleapis.com/token",
            &pem,
        )
        .unwrap();
        let input = build_fcm_jwt_input(&account, 1_700_000_000).unwrap();
        let (hdr, claims) = input.split_once('.').unwrap();
        let hdr_json: Value =
            serde_json::from_slice(&BASE64URL_NOPAD.decode(hdr.as_bytes()).unwrap()).unwrap();
        let claims_json: Value =
            serde_json::from_slice(&BASE64URL_NOPAD.decode(claims.as_bytes()).unwrap()).unwrap();
        assert_eq!(
            hdr_json,
            json!({"alg": "RS256", "typ": "JWT", "kid": "kid-42"})
        );
        assert_eq!(
            claims_json,
            json!({
                "iss": "push@example.com",
                "scope": FCM_MESSAGING_SCOPE,
                "aud": "https://oauth2.googleapis.com/token",
                "iat": 1_700_000_000,
                "exp": 1_700_003_600,
            })
        );
    }

    #[test]
    fn cached_token_respects_refresh_expiry_scope_and_clock_rollback() {
        let cached = CachedToken::new("secret-token", 1_000, 3_600, 300).with_scope_key("acct-a");
        assert_eq!(cached.refresh_at_unix_secs(), 4_300);
        assert_eq!(cached.expires_at_unix_secs(), 4_600);
        assert!(!cached.is_fresh(999));
        assert_eq!(
            cached.token_if_fresh_for("acct-a", 1_000),
            Some("secret-token")
        );
        assert_eq!(cached.token_if_fresh_for("acct-b", 1_000), None);
        assert!(cached.is_fresh(4_299));
        assert!(!cached.is_fresh(4_300));
        assert!(!cached.is_expired(4_599));
        assert!(cached.is_expired(4_600));
        let dbg = format!("{cached:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("secret-token"));
    }
}
