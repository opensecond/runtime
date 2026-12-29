//! Credential parsing and validation for APNs `.p8` keys and Google FCM service accounts.
//!
//! Private key material is decoded strictly from PKCS #8 PEM `PRIVATE KEY` blocks into
//! [`Zeroizing<Vec<u8>>`], wiping DER bytes from memory on drop. `Debug` implementations always
//! redact private key material.

use std::fmt;

use data_encoding::BASE64;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::error::CredentialError;

/// Exact PEM opening header required for PKCS #8 private keys.
pub const PEM_PRIVATE_KEY_BEGIN: &str = concat!("-----BEGIN ", "PRIVATE KEY-----");

/// Exact PEM closing footer required for PKCS #8 private keys.
pub const PEM_PRIVATE_KEY_END: &str = concat!("-----END ", "PRIVATE KEY-----");

/// Default Google `OAuth2` token endpoint used when a service-account JSON omits `token_uri`.
pub const DEFAULT_FCM_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";

/// Maximum length of a credential identifier such as `team_id` or `key_id`.
const MAX_ID_LEN: usize = 64;

/// Maximum length of an APNs bundle id or FCM project/email field.
const MAX_FIELD_LEN: usize = 255;

/// Maximum length of a URL field such as `token_uri`.
const MAX_URL_LEN: usize = 2048;

/// Suffix appended to an APNs bundle id to form a live-activity topic.
pub const LIVE_ACTIVITY_TOPIC_SUFFIX: &str = ".push-type.liveactivity";

/// Validated APNs provider credentials holding a zeroized PKCS #8 DER private key.
///
/// `Debug` redacts `private_key_der` unconditionally.
#[derive(Clone, PartialEq, Eq)]
pub struct ApnsCredentials {
    team_id: String,
    key_id: String,
    bundle_id: String,
    private_key_der: Zeroizing<Vec<u8>>,
}

impl ApnsCredentials {
    /// Parses and validates APNs credentials from a PKCS #8 PEM `.p8` private key.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialError`] if any identifier is empty/invalid or `pem` is not a valid
    /// single PKCS #8 `PRIVATE KEY` block.
    pub fn from_pem(
        team_id: impl Into<String>,
        key_id: impl Into<String>,
        bundle_id: impl Into<String>,
        pem: &str,
    ) -> Result<Self, CredentialError> {
        let der = parse_pkcs8_pem(pem)?;
        Self::build(team_id.into(), key_id.into(), bundle_id.into(), der)
    }

    /// Validates APNs credentials from raw PKCS #8 DER bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialError`] if any identifier is invalid or `der` is empty.
    pub fn from_der(
        team_id: impl Into<String>,
        key_id: impl Into<String>,
        bundle_id: impl Into<String>,
        der: Vec<u8>,
    ) -> Result<Self, CredentialError> {
        let der = Zeroizing::new(der);
        Self::build(team_id.into(), key_id.into(), bundle_id.into(), der)
    }

    fn build(
        team_id: String,
        key_id: String,
        bundle_id: String,
        private_key_der: Zeroizing<Vec<u8>>,
    ) -> Result<Self, CredentialError> {
        validate_alnum_id("team_id", &team_id)?;
        validate_alnum_id("key_id", &key_id)?;
        validate_header_token("bundle_id", &bundle_id, MAX_FIELD_LEN)?;
        if private_key_der.is_empty() {
            return Err(CredentialError::EmptyKeyMaterial);
        }
        Ok(Self {
            team_id,
            key_id,
            bundle_id,
            private_key_der,
        })
    }

    /// Returns the Apple developer team id (`iss` claim).
    #[must_use]
    pub fn team_id(&self) -> &str {
        &self.team_id
    }

    /// Returns the APNs key id (`kid` header).
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Returns the app bundle id (`apns-topic` for alert pushes).
    #[must_use]
    pub fn bundle_id(&self) -> &str {
        &self.bundle_id
    }

    /// Returns the live-activity topic (`<bundle_id>.push-type.liveactivity`).
    #[must_use]
    pub fn live_activity_topic(&self) -> String {
        format!("{}{LIVE_ACTIVITY_TOPIC_SUFFIX}", self.bundle_id)
    }

    /// Returns the zeroized PKCS #8 DER private key bytes for passing to a `JwtSigner`.
    #[must_use]
    pub fn private_key_der(&self) -> &[u8] {
        &self.private_key_der
    }
}

impl fmt::Debug for ApnsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApnsCredentials")
            .field("team_id", &self.team_id)
            .field("key_id", &self.key_id)
            .field("bundle_id", &self.bundle_id)
            .field("private_key_der", &"<redacted>")
            .finish()
    }
}

/// Raw JSON shape of a Google Cloud / Firebase service-account key file.
#[derive(Deserialize)]
struct RawServiceAccount {
    #[serde(default)]
    project_id: String,
    #[serde(default)]
    client_email: String,
    #[serde(default)]
    private_key_id: Option<String>,
    #[serde(default)]
    private_key: String,
    #[serde(default)]
    token_uri: Option<String>,
}

/// Validated Google service-account credentials for FCM HTTP v1.
///
/// The private key is decoded strictly from PKCS #8 PEM into [`Zeroizing<Vec<u8>>`] and wiped on
/// drop. `Debug` redacts `private_key_der` unconditionally.
#[derive(Clone, PartialEq, Eq)]
pub struct FcmServiceAccount {
    project_id: String,
    client_email: String,
    private_key_id: Option<String>,
    token_uri: String,
    private_key_der: Zeroizing<Vec<u8>>,
}

impl FcmServiceAccount {
    /// Parses a Google service-account JSON document into validated credentials.
    ///
    /// If `token_uri` is absent or empty, [`DEFAULT_FCM_TOKEN_URI`] is used.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialError`] on malformed JSON, invalid/empty fields, unsafe `token_uri`,
    /// or malformed PKCS #8 PEM private key material.
    pub fn from_json(json: &str) -> Result<Self, CredentialError> {
        let mut raw: RawServiceAccount = serde_json::from_str(json)
            .map_err(|err| CredentialError::InvalidJson(sanitize_json_error(&err)))?;
        // Wrap the PEM string immediately so it is wiped when this function returns.
        let private_key_pem = Zeroizing::new(std::mem::take(&mut raw.private_key));
        let token_uri = raw
            .token_uri
            .filter(|uri| !uri.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_FCM_TOKEN_URI.to_owned());
        let private_key_id = raw.private_key_id.filter(|kid| !kid.trim().is_empty());
        Self::from_pem(
            raw.project_id,
            raw.client_email,
            private_key_id,
            token_uri,
            &private_key_pem,
        )
    }

    /// Validates FCM service-account credentials from individual fields and a PKCS #8 PEM key.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialError`] if any field or the PEM private key is invalid.
    pub fn from_pem(
        project_id: impl Into<String>,
        client_email: impl Into<String>,
        private_key_id: Option<String>,
        token_uri: impl Into<String>,
        private_key_pem: &str,
    ) -> Result<Self, CredentialError> {
        let project_id = project_id.into();
        let client_email = client_email.into();
        let token_uri = token_uri.into();
        validate_project_id(&project_id)?;
        validate_header_token("client_email", &client_email, MAX_FIELD_LEN)?;
        if let Some(kid) = private_key_id.as_deref() {
            validate_header_token("private_key_id", kid, MAX_FIELD_LEN)?;
        }
        validate_endpoint_url("token_uri", &token_uri)?;
        let private_key_der = parse_pkcs8_pem(private_key_pem)?;
        Ok(Self {
            project_id,
            client_email,
            private_key_id,
            token_uri,
            private_key_der,
        })
    }

    /// Returns the Firebase project id.
    #[must_use]
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    /// Returns the service-account email (`iss` claim).
    #[must_use]
    pub fn client_email(&self) -> &str {
        &self.client_email
    }

    /// Returns the optional private key id (`kid` header).
    #[must_use]
    pub fn private_key_id(&self) -> Option<&str> {
        self.private_key_id.as_deref()
    }

    /// Returns the `OAuth2` token endpoint URL (`aud` claim and token-exchange URL).
    #[must_use]
    pub fn token_uri(&self) -> &str {
        &self.token_uri
    }

    /// Returns the zeroized PKCS #8 DER private key bytes for passing to a `JwtSigner`.
    #[must_use]
    pub fn private_key_der(&self) -> &[u8] {
        &self.private_key_der
    }
}

impl fmt::Debug for FcmServiceAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FcmServiceAccount")
            .field("project_id", &self.project_id)
            .field("client_email", &self.client_email)
            .field("private_key_id", &self.private_key_id)
            .field("token_uri", &self.token_uri)
            .field("private_key_der", &"<redacted>")
            .finish()
    }
}

/// Strictly decodes a single PKCS #8 PEM `PRIVATE KEY` block into zeroized DER bytes.
///
/// Rejects missing/duplicate headers or footers, out-of-order markers, non-PKCS #8 key headers
/// (such as `RSA PRIVATE KEY` or `EC PRIVATE KEY`), trailing text outside the PEM block,
/// invalid base64, and empty DER payloads.
///
/// # Errors
///
/// Returns [`CredentialError::InvalidPem`] or [`CredentialError::EmptyKeyMaterial`].
pub fn parse_pkcs8_pem(pem: &str) -> Result<Zeroizing<Vec<u8>>, CredentialError> {
    let trimmed = pem.trim();
    if trimmed.is_empty() {
        return Err(CredentialError::InvalidPem("empty PEM text"));
    }
    let Some(after_begin) = trimmed.strip_prefix(PEM_PRIVATE_KEY_BEGIN) else {
        return Err(CredentialError::InvalidPem(
            "must begin with PKCS #8 PRIVATE KEY header",
        ));
    };
    let Some(body_with_nl) = after_begin.strip_suffix(PEM_PRIVATE_KEY_END) else {
        return Err(CredentialError::InvalidPem(
            "must end with PKCS #8 PRIVATE KEY footer",
        ));
    };
    if body_with_nl.contains("-----BEGIN ") || body_with_nl.contains("-----END ") {
        return Err(CredentialError::InvalidPem(
            "must contain exactly one PRIVATE KEY block",
        ));
    }
    if !(body_with_nl.starts_with('\n') || body_with_nl.starts_with("\r\n")) {
        return Err(CredentialError::InvalidPem(
            "PEM header must be followed by a line break",
        ));
    }
    if !(body_with_nl.ends_with('\n') || body_with_nl.ends_with("\r\n")) {
        return Err(CredentialError::InvalidPem(
            "PEM footer must be preceded by a line break",
        ));
    }
    let compact: Zeroizing<String> = Zeroizing::new(
        body_with_nl
            .chars()
            .filter(|ch| !ch.is_ascii_whitespace())
            .collect(),
    );
    if compact.is_empty() {
        return Err(CredentialError::InvalidPem("PEM body is empty"));
    }
    let der = BASE64
        .decode(compact.as_bytes())
        .map_err(|_| CredentialError::InvalidPem("PEM body is not valid base64"))?;
    if der.is_empty() {
        return Err(CredentialError::EmptyKeyMaterial);
    }
    Ok(Zeroizing::new(der))
}

/// Validates an endpoint URL: requires `https://`, or `http://` only for loopback hosts, and
/// forbids queries, fragments, userinfo, control bytes, and spaces.
pub(crate) fn validate_endpoint_url(field: &'static str, url: &str) -> Result<(), CredentialError> {
    if url.is_empty() {
        return Err(CredentialError::EmptyField(field));
    }
    if url.len() > MAX_URL_LEN {
        return Err(CredentialError::InvalidField {
            field,
            reason: "exceeds maximum length",
        });
    }
    if !url.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(CredentialError::InvalidField {
            field,
            reason: "must contain only visible ASCII bytes",
        });
    }
    if url.contains(['?', '#', '@']) {
        return Err(CredentialError::InvalidField {
            field,
            reason: "must not include query, fragment, or credentials",
        });
    }
    let (rest, secure) = if let Some(rest) = url.strip_prefix("https://") {
        (rest, true)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (rest, false)
    } else {
        return Err(CredentialError::InvalidField {
            field,
            reason: "must use https:// (or loopback http://)",
        });
    };
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() {
        return Err(CredentialError::InvalidField {
            field,
            reason: "missing host",
        });
    }
    if !secure {
        let host = authority
            .rsplit_once(':')
            .filter(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
            .map_or(authority, |(host, _)| host);
        if !matches!(host, "127.0.0.1" | "[::1]" | "localhost") {
            return Err(CredentialError::InvalidField {
                field,
                reason: "plain http:// is only allowed for loopback hosts",
            });
        }
    }
    Ok(())
}

fn validate_alnum_id(field: &'static str, value: &str) -> Result<(), CredentialError> {
    if value.is_empty() {
        return Err(CredentialError::EmptyField(field));
    }
    if value.len() > MAX_ID_LEN {
        return Err(CredentialError::InvalidField {
            field,
            reason: "exceeds maximum length",
        });
    }
    if !value.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(CredentialError::InvalidField {
            field,
            reason: "must contain only ASCII letters and digits",
        });
    }
    Ok(())
}

fn validate_project_id(value: &str) -> Result<(), CredentialError> {
    if value.is_empty() {
        return Err(CredentialError::EmptyField("project_id"));
    }
    if value.len() > MAX_FIELD_LEN {
        return Err(CredentialError::InvalidField {
            field: "project_id",
            reason: "exceeds maximum length",
        });
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(CredentialError::InvalidField {
            field: "project_id",
            reason: "must contain only ASCII letters, digits, '-', '_', or '.'",
        });
    }
    Ok(())
}

fn validate_header_token(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), CredentialError> {
    if value.is_empty() {
        return Err(CredentialError::EmptyField(field));
    }
    if value.len() > max_len {
        return Err(CredentialError::InvalidField {
            field,
            reason: "exceeds maximum length",
        });
    }
    if !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(CredentialError::InvalidField {
            field,
            reason: "must contain only visible ASCII bytes",
        });
    }
    Ok(())
}

/// Formats a `serde_json` error without echoing any field values that might hold key material.
fn sanitize_json_error(err: &serde_json::Error) -> String {
    format!(
        "{:?} at line {} column {}",
        err.classify(),
        err.line(),
        err.column()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pem(der: &[u8]) -> String {
        format!(
            "{PEM_PRIVATE_KEY_BEGIN}\n{}\n{PEM_PRIVATE_KEY_END}\n",
            BASE64.encode(der)
        )
    }

    #[test]
    fn pkcs8_pem_round_trips_and_rejects_malformed_inputs() {
        let der = b"fake-der-key-bytes-for-unit-test";
        let pem = sample_pem(der);
        assert_eq!(parse_pkcs8_pem(&pem).unwrap().as_slice(), der);

        let rsa = format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----",
            BASE64.encode(der)
        );
        assert!(parse_pkcs8_pem(&rsa).is_err());
        assert!(parse_pkcs8_pem("").is_err());
        assert!(parse_pkcs8_pem(PEM_PRIVATE_KEY_BEGIN).is_err());
        assert!(
            parse_pkcs8_pem(&format!("{PEM_PRIVATE_KEY_BEGIN}\n\n{PEM_PRIVATE_KEY_END}")).is_err()
        );
        assert!(parse_pkcs8_pem(&format!("{pem}\n{pem}")).is_err());
        assert!(parse_pkcs8_pem(&format!("prefix\n{pem}")).is_err());
        assert!(
            parse_pkcs8_pem(&format!(
                "{PEM_PRIVATE_KEY_BEGIN}\n!!!not-base64!!!\n{PEM_PRIVATE_KEY_END}"
            ))
            .is_err()
        );
    }

    #[test]
    fn apns_and_fcm_debug_redact_private_keys() {
        let der = b"super-secret-pkcs8-private-key-material";
        let pem = sample_pem(der);
        let apns =
            ApnsCredentials::from_pem("TEAM123456", "KEY1234567", "com.example.app", &pem).unwrap();
        let dbg = format!("{apns:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("super-secret"));
        assert_eq!(
            apns.live_activity_topic(),
            "com.example.app.push-type.liveactivity"
        );

        let json = serde_json::json!({
            "project_id": "demo-project",
            "client_email": "push@example.com",
            "private_key_id": "kid-1",
            "private_key": pem,
        })
        .to_string();
        let fcm = FcmServiceAccount::from_json(&json).unwrap();
        let fcm_dbg = format!("{fcm:?}");
        assert!(fcm_dbg.contains("<redacted>"));
        assert!(!fcm_dbg.contains("super-secret"));
        assert_eq!(fcm.token_uri(), DEFAULT_FCM_TOKEN_URI);
    }

    #[test]
    fn rejects_non_https_non_loopback_token_uri() {
        let pem = sample_pem(b"key-bytes");
        assert!(
            FcmServiceAccount::from_pem(
                "demo-project",
                "push@example.com",
                None,
                "http://oauth2.example.com/token",
                &pem,
            )
            .is_err()
        );
        assert!(
            FcmServiceAccount::from_pem(
                "demo-project",
                "push@example.com",
                None,
                "http://127.0.0.1:8080/token",
                &pem,
            )
            .is_ok()
        );
    }
}
