//! Typed error enums for `opensecond-model-gateway`.
//!
//! Every enum is `#[non_exhaustive]` so downstream callers can handle failures explicitly while
//! allowing future variants without breaking matches. No error variant carries raw API keys,
//! bearer tokens, or credential headers.

use thiserror::Error;

/// Validation failure for provider configuration, keys, URLs, model names, paths, or bridge tokens.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ValidationError {
    /// Provider identifier was not recognized.
    #[error("{provider} is not a supported model provider")]
    UnknownProvider {
        /// Unrecognized provider identifier.
        provider: String,
    },
    /// An API key was supplied for a provider that does not accept one.
    #[error("{provider} does not accept an API key")]
    UnexpectedApiKey {
        /// Provider display name.
        provider: &'static str,
    },
    /// A required API key was omitted or blank.
    #[error("{provider} requires an API key")]
    MissingApiKey {
        /// Provider display name.
        provider: &'static str,
    },
    /// An API key failed format, prefix, or length checks.
    #[error("invalid API key: {reason}")]
    InvalidApiKey {
        /// Reason validation failed (never contains the key).
        reason: &'static str,
    },
    /// A base URL was supplied for a provider that does not accept one.
    #[error("{provider} does not accept a base URL")]
    UnexpectedBaseUrl {
        /// Provider display name.
        provider: &'static str,
    },
    /// A required base URL was omitted or blank.
    #[error("{provider} requires a base URL")]
    MissingBaseUrl {
        /// Provider display name.
        provider: &'static str,
    },
    /// A base URL failed scheme, host, character, or length checks.
    #[error("invalid base URL: {reason}")]
    InvalidBaseUrl {
        /// Reason validation failed.
        reason: &'static str,
    },
    /// A required model identifier was omitted or blank.
    #[error("{provider} requires a model name")]
    MissingModel {
        /// Provider display name.
        provider: &'static str,
    },
    /// A model name exceeded length bounds or contained control characters.
    #[error("invalid model name: {reason}")]
    InvalidModel {
        /// Reason validation failed.
        reason: &'static str,
    },
    /// A CLI path override was supplied for a provider that does not accept one.
    #[error("{provider} does not accept a {field}")]
    UnexpectedPath {
        /// Provider display name.
        provider: &'static str,
        /// Field name (`"binary path"` or `"config directory"`).
        field: &'static str,
    },
    /// A CLI path override exceeded length bounds or contained control characters.
    #[error("invalid {field}: {reason}")]
    InvalidPath {
        /// Field name (`"binary path"` or `"config directory"`).
        field: &'static str,
        /// Reason validation failed.
        reason: &'static str,
    },
    /// A loopback bridge token failed format or length checks.
    #[error("invalid bridge token: {reason}")]
    InvalidToken {
        /// Reason validation failed (never contains the token).
        reason: &'static str,
    },
}

/// Failure while translating an Anthropic Messages request or Chat Completions payload.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum TranslationError {
    /// Request contained an unsupported construct (for example a file-ID image source).
    #[error("invalid request: {reason}")]
    InvalidRequest {
        /// Human-readable reason matching Anthropic `invalid_request_error` guidance.
        reason: String,
    },
}

/// Failure reported by a pluggable [`crate::http::HttpTransport`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum TransportError {
    /// Underlying client failed to execute the request.
    #[error("transport failed: {message}")]
    Failed {
        /// Sanitized error message from the host transport.
        message: String,
    },
    /// Request timed out before a response arrived.
    #[error("transport request timed out")]
    Timeout,
    /// A scripted test transport received an unexpected request.
    #[error("unexpected mock request: {method} {url}")]
    UnexpectedCall {
        /// HTTP method name.
        method: &'static str,
        /// Requested URL.
        url: String,
    },
}

/// Failure while building a `/v1/models` probe request or parsing its response.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ProbeError {
    /// Probe target configuration was invalid.
    #[error(transparent)]
    Validation(#[from] ValidationError),
    /// Transport call failed.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// Provider rejected credentials (`401` or `403`).
    #[error("{provider} refused the probe request (HTTP {status})")]
    Refused {
        /// Provider display name.
        provider: &'static str,
        /// HTTP status code (`401` or `403`).
        status: u16,
    },
    /// Local Ollama version is older than [`crate::probe::OLLAMA_SINCE`].
    #[error("{provider} {version} is too old (requires {required} or later)")]
    TooOld {
        /// Provider display name.
        provider: &'static str,
        /// Reported version string.
        version: String,
        /// Minimum required version string.
        required: &'static str,
    },
    /// Provider returned an unexpected non-2xx HTTP status.
    #[error("{provider} returned HTTP {status}")]
    UnexpectedStatus {
        /// Provider display name.
        provider: &'static str,
        /// HTTP status code.
        status: u16,
    },
    /// Provider returned 2xx with a body that could not be parsed as expected.
    #[error("{provider} returned an invalid probe response: {reason}")]
    InvalidResponse {
        /// Provider display name.
        provider: &'static str,
        /// Description of the structural mismatch.
        reason: &'static str,
    },
}

/// Top-level error wrapper across all `opensecond-model-gateway` modules.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum GatewayError {
    /// Configuration or secret validation failed.
    #[error(transparent)]
    Validation(#[from] ValidationError),
    /// Wire translation failed.
    #[error(transparent)]
    Translation(#[from] TranslationError),
    /// Provider probe failed.
    #[error(transparent)]
    Probe(#[from] ProbeError),
    /// Pluggable HTTP transport failed.
    #[error(transparent)]
    Transport(#[from] TransportError),
}
