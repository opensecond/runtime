//! Typed error enums for `opensecond-push`.
//!
//! Every error type is `#[non_exhaustive]` and avoids embedding raw key material, bearer tokens,
//! or unredacted authorization headers in its `Display` or `Debug` output.

use thiserror::Error;

/// Top-level error returned by high-level APNs and FCM operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PushError {
    /// A device registration token or live-activity token failed validation.
    #[error(transparent)]
    Token(#[from] TokenError),
    /// A provider credential (PEM key or service-account JSON) failed validation.
    #[error(transparent)]
    Credential(#[from] CredentialError),
    /// JWT construction or signing failed.
    #[error(transparent)]
    Signing(#[from] SigningError),
    /// The HTTP transport failed or rejected the request.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// A push service returned an unexpected protocol response or an invalid header/URL value.
    #[error("push protocol error: {0}")]
    Protocol(String),
}

/// Why a mobile push registration token was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum TokenError {
    /// Not a valid APNs device token (must be exactly 64 lowercase ASCII hex digits).
    #[error("invalid APNs device token: expected 64 lowercase hex digits")]
    InvalidApnsToken,
    /// Not a valid APNs live-activity push token (must be an even number of 64 to 1024 lowercase
    /// ASCII hex digits).
    #[error(
        "invalid APNs live-activity token: expected an even number of 64 to 1024 lowercase hex digits"
    )]
    InvalidLiveActivityToken,
    /// Not a valid FCM registration token (must be 32 to 4096 ASCII alphanumeric, `_`, `:`, or
    /// `-` characters).
    #[error(
        "invalid FCM registration token: expected 32 to 4096 ASCII alphanumeric, '_', ':', or '-' bytes"
    )]
    InvalidFcmToken,
}

/// Why an APNs or FCM credential failed parsing or validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum CredentialError {
    /// The input is not a valid single PKCS #8 PEM `PRIVATE KEY` block.
    #[error("invalid PKCS #8 PEM private key: {0}")]
    InvalidPem(&'static str),
    /// The decoded PKCS #8 DER key material is empty.
    #[error("decoded PKCS #8 DER key material is empty")]
    EmptyKeyMaterial,
    /// A required credential field is empty or whitespace-only.
    #[error("credential field `{0}` must not be empty")]
    EmptyField(&'static str),
    /// A credential field failed format or safety checks.
    #[error("invalid credential field `{field}`: {reason}")]
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Safe reason string without secret values.
        reason: &'static str,
    },
    /// A Google service-account JSON document could not be parsed.
    #[error("invalid service-account JSON: {0}")]
    InvalidJson(String),
}

/// Why JWT input encoding, signing, or assembly failed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SigningError {
    /// A signing input or assembled JWT was malformed.
    #[error("invalid JWT input: {0}")]
    InvalidInput(&'static str),
    /// The signer rejected the PKCS #8 key bytes.
    #[error("signing key rejected: {0}")]
    InvalidKey(String),
    /// The signer failed to produce a signature.
    #[error("signing failed: {0}")]
    SignFailed(String),
    /// JSON serialization of the JWT header or claims failed.
    #[error("JWT serialization failed: {0}")]
    Serialization(String),
    /// The signer returned an empty or invalid-length signature.
    #[error("invalid signature: {0}")]
    InvalidSignature(&'static str),
}

/// Why a pluggable HTTP transport call failed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum TransportError {
    /// A network or TLS error prevented receiving an HTTP response.
    #[error("transport network error: {0}")]
    Network(String),
    /// The request could not be encoded or sent by the transport.
    #[error("invalid HTTP request: {0}")]
    InvalidRequest(String),
    /// The response could not be read or decoded.
    #[error("invalid HTTP response: {0}")]
    InvalidResponse(String),
    /// The request timed out before receiving a response.
    #[error("HTTP request timed out")]
    Timeout,
    /// A mock transport had no scripted response remaining.
    #[error("mock transport has no remaining scripted responses")]
    Exhausted,
}
