//! Provider catalog, secret wrappers, and configuration validation rules.
//!
//! All validation is pure and zero-I/O:
//!
//! - [`ApiKey`] and [`BridgeToken`] wrap `Zeroizing<String>`, redact their `Debug` output,
//!   compute SHA-256 fingerprints via `data-encoding` URL-safe base64, and compare in constant
//!   time using `subtle::ConstantTimeEq`.
//! - [`validate_base_url`] enforces `https://` for remote hosts and allows plain `http://` only
//!   for strict loopback literals (`127.0.0.1`, `[::1]`, `localhost`) so API keys are never sent
//!   in the clear over a network.

use std::fmt;
use std::ops::RangeInclusive;
use std::str::FromStr;

use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::error::ValidationError;

/// Prefix required on every Anthropic API key.
pub const ANTHROPIC_KEY_PREFIX: &str = "sk-ant-";

/// Minimum accepted length for provider API keys and bridge tokens (bytes).
pub const MIN_KEY_LENGTH: usize = 8;

/// Maximum accepted length for provider API keys and bridge tokens (bytes).
pub const MAX_KEY_LENGTH: usize = 512;

/// Inclusive length range for provider API keys and bridge tokens.
pub const KEY_LENGTH_RANGE: RangeInclusive<usize> = MIN_KEY_LENGTH..=MAX_KEY_LENGTH;

/// Maximum accepted length for a model identifier (Unicode scalar values).
pub const MAX_MODEL_LENGTH: usize = 200;

/// Maximum accepted length for CLI path overrides (Unicode scalar values).
pub const MAX_PATH_LENGTH: usize = 1024;

/// Maximum accepted length for provider base URLs (bytes).
pub const MAX_BASE_URL_LENGTH: usize = 2048;

/// Number of leading SHA-256 bytes encoded into a key or token fingerprint.
const FINGERPRINT_BYTES: usize = 12;

/// Whether a provider requires, allows, or rejects a configuration field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Takes {
    Required,
    Optional,
    No,
}

/// Supported model providers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProviderKind {
    /// Local Claude Code CLI using its own login session.
    #[serde(rename = "claude")]
    Claude,
    /// Anthropic's Messages API with an API key.
    #[serde(rename = "anthropic")]
    Anthropic,
    /// `OpenAI`'s Chat Completions API (reached via the loopback bridge).
    #[serde(rename = "openai")]
    OpenAi,
    /// `DeepSeek`'s Anthropic-compatible endpoint.
    #[serde(rename = "deepseek")]
    DeepSeek,
    /// `OpenRouter`.
    #[serde(rename = "openrouter")]
    OpenRouter,
    /// Local Ollama speaking Anthropic's Messages API (`0.14` or later).
    #[serde(rename = "ollama")]
    Ollama,
    /// Any custom endpoint that speaks Anthropic's Messages API.
    #[serde(rename = "anthropic-compatible")]
    CustomAnthropic,
    /// Any custom endpoint that speaks `OpenAI`'s Chat Completions API (via the loopback bridge).
    #[serde(rename = "openai-compatible")]
    CustomOpenAi,
}

impl ProviderKind {
    /// Every supported provider in canonical catalog order.
    pub const ALL: [Self; 8] = [
        Self::Claude,
        Self::Anthropic,
        Self::DeepSeek,
        Self::OpenRouter,
        Self::Ollama,
        Self::CustomAnthropic,
        Self::OpenAi,
        Self::CustomOpenAi,
    ];

    /// Parses a wire provider identifier.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::UnknownProvider`] when `raw` does not match a known provider.
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        let trimmed = raw.trim();
        Self::ALL
            .into_iter()
            .find(|provider| provider.as_str() == trimmed)
            .ok_or_else(|| ValidationError::UnknownProvider {
                provider: trimmed.to_owned(),
            })
    }

    /// Canonical wire identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Anthropic => "anthropic",
            Self::OpenAi => "openai",
            Self::DeepSeek => "deepseek",
            Self::OpenRouter => "openrouter",
            Self::Ollama => "ollama",
            Self::CustomAnthropic => "anthropic-compatible",
            Self::CustomOpenAi => "openai-compatible",
        }
    }

    /// Human-readable name suitable for error messages and UI labels.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Claude => "Claude",
            Self::Anthropic => "Anthropic",
            Self::OpenAi => "OpenAI",
            Self::DeepSeek => "DeepSeek",
            Self::OpenRouter => "OpenRouter",
            Self::Ollama => "Ollama",
            Self::CustomAnthropic => "The Anthropic-compatible endpoint",
            Self::CustomOpenAi => "The OpenAI-compatible endpoint",
        }
    }

    /// Whether an Anthropic-speaking CLI reaches this provider through the `OpenAI` bridge.
    pub const fn is_bridged(self) -> bool {
        matches!(self, Self::OpenAi | Self::CustomOpenAi)
    }

    /// Default endpoint base URL, when the provider has a standard one.
    pub const fn default_url(self) -> Option<&'static str> {
        match self {
            Self::DeepSeek => Some("https://api.deepseek.com"),
            Self::OpenRouter => Some("https://openrouter.ai/api"),
            Self::Ollama => Some("http://localhost:11434"),
            Self::OpenAi => Some("https://api.openai.com/v1"),
            Self::Claude | Self::Anthropic | Self::CustomAnthropic | Self::CustomOpenAi => None,
        }
    }

    /// Default `(primary, fast)` model pair when the provider defines defaults.
    pub const fn default_models(self) -> (Option<&'static str>, Option<&'static str>) {
        match self {
            Self::DeepSeek => (Some("deepseek-v4-pro"), Some("deepseek-v4-flash")),
            _ => (None, None),
        }
    }

    /// Secret slot name for storing this provider's API key.
    pub fn secret_name(self) -> String {
        format!("agent-{}-key", self.as_str())
    }

    /// Whether this provider requires an API key.
    pub const fn requires_key(self) -> bool {
        matches!(self.takes_key(), Takes::Required)
    }

    /// Whether this provider requires an explicit base URL.
    pub const fn requires_base_url(self) -> bool {
        matches!(self.takes_base_url(), Takes::Required)
    }

    /// Whether saving this provider requires a model name to be selected.
    pub const fn requires_model(self) -> bool {
        matches!(self.takes_model(), Takes::Required)
    }

    /// Whether this provider accepts CLI path overrides (`binary_path`, `config_dir`).
    pub const fn accepts_cli_paths(self) -> bool {
        matches!(self.takes_cli_paths(), Takes::Optional)
    }

    const fn takes_key(self) -> Takes {
        match self {
            Self::Anthropic
            | Self::DeepSeek
            | Self::OpenRouter
            | Self::CustomAnthropic
            | Self::OpenAi => Takes::Required,
            Self::CustomOpenAi => Takes::Optional,
            Self::Claude | Self::Ollama => Takes::No,
        }
    }

    const fn takes_base_url(self) -> Takes {
        match self {
            Self::CustomAnthropic | Self::CustomOpenAi => Takes::Required,
            Self::DeepSeek | Self::OpenRouter | Self::Ollama | Self::OpenAi => Takes::Optional,
            Self::Claude | Self::Anthropic => Takes::No,
        }
    }

    const fn takes_model(self) -> Takes {
        match self {
            Self::OpenRouter
            | Self::Ollama
            | Self::CustomAnthropic
            | Self::OpenAi
            | Self::CustomOpenAi => Takes::Required,
            Self::Claude | Self::Anthropic | Self::DeepSeek => Takes::Optional,
        }
    }

    const fn takes_cli_paths(self) -> Takes {
        match self {
            Self::Claude => Takes::Optional,
            _ => Takes::No,
        }
    }
}

impl fmt::Display for ProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ProviderKind {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// A validated provider API key.
///
/// The inner buffer is zeroized on drop, `Debug` never prints the key, and equality compares
/// SHA-256 digests in constant time.
#[derive(Clone)]
pub struct ApiKey {
    secret: Zeroizing<String>,
    digest: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKey(<redacted>)")
    }
}

impl PartialEq for ApiKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.digest.ct_eq(other.digest.as_slice()))
    }
}

impl Eq for ApiKey {}

impl ApiKey {
    /// Validates and wraps an API key for any non-Anthropic provider.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::InvalidApiKey`] when the trimmed key is outside
    /// [`KEY_LENGTH_RANGE`] or contains whitespace / non-graphic ASCII bytes.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, ValidationError> {
        validate_generic_key(raw.as_ref()).map(Self::from_validated)
    }

    /// Validates and wraps an API key with provider-specific rules (requiring
    /// [`ANTHROPIC_KEY_PREFIX`] and `[A-Za-z0-9_-]` for [`ProviderKind::Anthropic`]).
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::InvalidApiKey`] on length, character, or prefix failure.
    pub fn for_provider(
        provider: ProviderKind,
        raw: impl AsRef<str>,
    ) -> Result<Self, ValidationError> {
        validate_api_key(provider, raw.as_ref())
    }

    fn from_validated(secret: String) -> Self {
        let digest = sha256_bytes(secret.as_bytes());
        Self {
            secret: Zeroizing::new(secret),
            digest,
        }
    }

    /// Returns the raw key value for wire headers.
    pub fn as_str(&self) -> &str {
        self.secret.as_str()
    }

    /// Returns the last four characters, allowing keys to be distinguished without leaking them.
    pub fn hint(&self) -> String {
        let count = self.secret.chars().count();
        self.secret.chars().skip(count.saturating_sub(4)).collect()
    }

    /// Returns a URL-safe base64 prefix of the key's SHA-256 digest.
    pub fn fingerprint(&self) -> String {
        BASE64URL_NOPAD.encode(&self.digest[..FINGERPRINT_BYTES])
    }

    /// Compares `candidate` against this key in constant time via SHA-256 digests.
    pub fn matches(&self, candidate: &str) -> bool {
        let candidate_digest = sha256_bytes(candidate.as_bytes());
        bool::from(self.digest.ct_eq(candidate_digest.as_slice()))
    }
}

/// An ephemeral bearer token authenticating a local CLI launch against the loopback bridge.
///
/// The token and its SHA-256 digest are zeroized on drop, `Debug` never prints the secret, and
/// verification compares digests in constant time via `subtle::ConstantTimeEq`.
#[derive(Clone)]
pub struct BridgeToken {
    secret: Zeroizing<String>,
    digest: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for BridgeToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BridgeToken(<redacted>)")
    }
}

impl PartialEq for BridgeToken {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.digest.ct_eq(other.digest.as_slice()))
    }
}

impl Eq for BridgeToken {}

impl BridgeToken {
    /// Validates and wraps a bridge token (trimmed, visible ASCII, [`KEY_LENGTH_RANGE`]).
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::InvalidToken`] when the token is empty, too short, too long, or
    /// contains whitespace / non-graphic ASCII bytes.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, ValidationError> {
        let trimmed = raw.as_ref().trim();
        if !KEY_LENGTH_RANGE.contains(&trimmed.len()) {
            return Err(ValidationError::InvalidToken {
                reason: "length must be between 8 and 512 bytes",
            });
        }
        if !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(ValidationError::InvalidToken {
                reason: "must contain only visible ASCII characters without spaces",
            });
        }
        let digest = sha256_bytes(trimmed.as_bytes());
        Ok(Self {
            secret: Zeroizing::new(trimmed.to_owned()),
            digest,
        })
    }

    /// Returns the raw token for configuring `ANTHROPIC_AUTH_TOKEN` on the loopback bridge.
    pub fn as_str(&self) -> &str {
        self.secret.as_str()
    }

    /// Verifies `candidate` in constant time without leaking token bytes or length.
    pub fn verify(&self, candidate: &str) -> bool {
        let candidate_digest = sha256_bytes(candidate.as_bytes());
        bool::from(self.digest.ct_eq(candidate_digest.as_slice()))
    }

    /// Returns a URL-safe base64 prefix of the token's SHA-256 digest.
    pub fn fingerprint(&self) -> String {
        BASE64URL_NOPAD.encode(&self.digest[..FINGERPRINT_BYTES])
    }
}

/// Unvalidated provider configuration submitted by a caller.
///
/// `Debug` redacts `api_key` so logging a request never exposes credentials.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderRequest {
    /// Provider wire identifier (see [`ProviderKind::as_str`]).
    pub provider: String,
    /// Optional API key (required, optional, or forbidden depending on provider).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    /// Optional base URL override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// Optional primary model name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Optional fast model name for quick side calls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fast_model: Option<String>,
    /// Optional CLI binary path override (only accepted for [`ProviderKind::Claude`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    /// Optional CLI configuration directory override (only accepted for [`ProviderKind::Claude`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_dir: Option<String>,
}

impl fmt::Debug for ProviderRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderRequest")
            .field("provider", &self.provider)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("fast_model", &self.fast_model)
            .field("binary_path", &self.binary_path)
            .field("config_dir", &self.config_dir)
            .finish()
    }
}

/// Validated provider configuration ready for probing or environment synthesis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedProviderConfig {
    /// Recognized provider kind.
    pub provider: ProviderKind,
    /// Validated API key, if present.
    pub api_key: Option<ApiKey>,
    /// Normalized base URL override (trailing `/` removed), if provided.
    pub base_url: Option<String>,
    /// Validated primary model identifier, if provided.
    pub model: Option<String>,
    /// Validated fast model identifier, if provided.
    pub fast_model: Option<String>,
    /// Validated CLI binary path override, if provided.
    pub binary_path: Option<String>,
    /// Validated CLI config directory override, if provided.
    pub config_dir: Option<String>,
}

impl ValidatedProviderConfig {
    /// Returns the explicit base URL override, falling back to the provider's default URL.
    pub fn effective_base_url(&self) -> Option<&str> {
        self.base_url
            .as_deref()
            .or_else(|| self.provider.default_url())
    }
}

/// Validates a [`ProviderRequest`] for form (suitable for probing `/v1/models`).
///
/// # Errors
///
/// Returns [`ValidationError`] if the provider is unknown or any field violates that provider's
/// requirement or format rules.
pub fn validate_provider_request(
    request: &ProviderRequest,
) -> Result<ValidatedProviderConfig, ValidationError> {
    let provider = ProviderKind::parse(&request.provider)?;
    let name = provider.display_name();

    let api_key = match (
        provider.takes_key(),
        trimmed_opt(request.api_key.as_deref()),
    ) {
        (Takes::No, Some(_)) => return Err(ValidationError::UnexpectedApiKey { provider: name }),
        (Takes::Required, None) => return Err(ValidationError::MissingApiKey { provider: name }),
        (_, Some(raw)) => Some(validate_api_key(provider, raw)?),
        (_, None) => None,
    };

    let base_url = match (
        provider.takes_base_url(),
        trimmed_opt(request.base_url.as_deref()),
    ) {
        (Takes::No, Some(_)) => return Err(ValidationError::UnexpectedBaseUrl { provider: name }),
        (Takes::Required, None) => return Err(ValidationError::MissingBaseUrl { provider: name }),
        (_, Some(raw)) => Some(validate_base_url(raw)?),
        (_, None) => None,
    };

    let model = trimmed_opt(request.model.as_deref())
        .map(validate_model_name)
        .transpose()?;
    let fast_model = trimmed_opt(request.fast_model.as_deref())
        .map(validate_model_name)
        .transpose()?;

    let binary_path = check_cli_path(
        provider,
        trimmed_opt(request.binary_path.as_deref()),
        "binary path",
    )?;
    let config_dir = check_cli_path(
        provider,
        trimmed_opt(request.config_dir.as_deref()),
        "config directory",
    )?;

    Ok(ValidatedProviderConfig {
        provider,
        api_key,
        base_url,
        model,
        fast_model,
        binary_path,
        config_dir,
    })
}

/// Validates a [`ProviderRequest`] for persistence, additionally requiring a model selection
/// when [`ProviderKind::requires_model`] is `true`.
///
/// # Errors
///
/// Returns [`ValidationError`] on any form error or [`ValidationError::MissingModel`].
pub fn validate_for_save(
    request: &ProviderRequest,
) -> Result<ValidatedProviderConfig, ValidationError> {
    let config = validate_provider_request(request)?;
    if config.provider.requires_model() && config.model.is_none() {
        return Err(ValidationError::MissingModel {
            provider: config.provider.display_name(),
        });
    }
    Ok(config)
}

/// Validates an API key against `provider`'s format rules.
///
/// # Errors
///
/// Returns [`ValidationError::InvalidApiKey`] when length, charset, or Anthropic prefix checks
/// fail.
pub fn validate_api_key(provider: ProviderKind, raw: &str) -> Result<ApiKey, ValidationError> {
    let key = validate_generic_key(raw)?;
    if provider == ProviderKind::Anthropic {
        let valid_anthropic = key.starts_with(ANTHROPIC_KEY_PREFIX)
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !valid_anthropic {
            return Err(ValidationError::InvalidApiKey {
                reason: "Anthropic API keys must start with sk-ant- and contain only ASCII letters, digits, '-' or '_'",
            });
        }
    }
    Ok(ApiKey::from_validated(key))
}

fn validate_generic_key(raw: &str) -> Result<String, ValidationError> {
    let trimmed = raw.trim();
    if !KEY_LENGTH_RANGE.contains(&trimmed.len()) {
        return Err(ValidationError::InvalidApiKey {
            reason: "length must be between 8 and 512 bytes",
        });
    }
    if !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(ValidationError::InvalidApiKey {
            reason: "must contain only visible ASCII characters without spaces",
        });
    }
    Ok(trimmed.to_owned())
}

/// Validates and normalizes a provider base URL (trailing `/` removed).
///
/// Allows `https://` for any valid host, and plain `http://` only for strict loopback literals
/// (`127.0.0.1`, `[::1]`, `localhost`). Queries, fragments, embedded credentials, and unsafe URL
/// bytes are rejected.
///
/// # Errors
///
/// Returns [`ValidationError::InvalidBaseUrl`] on any policy violation.
pub fn validate_base_url(raw: &str) -> Result<String, ValidationError> {
    let trimmed = raw.trim();
    let invalid = |reason| ValidationError::InvalidBaseUrl { reason };

    if trimmed.is_empty() {
        return Err(invalid("must not be empty"));
    }
    if trimmed.len() > MAX_BASE_URL_LENGTH {
        return Err(invalid("longer than 2048 bytes"));
    }
    if !trimmed.bytes().all(is_url_byte) {
        return Err(invalid("contains a character outside the safe URL set"));
    }
    if trimmed.contains(['?', '#', '@']) {
        return Err(invalid(
            "must not contain a query, fragment, or embedded credentials",
        ));
    }

    let (rest, secure) = if let Some(rest) = trimmed.strip_prefix("https://") {
        (rest, true)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        (rest, false)
    } else {
        return Err(invalid("must start with https:// or loopback http://"));
    };

    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() {
        return Err(invalid("missing host"));
    }

    let (host, port) = split_authority(authority)?;
    if host.is_empty() {
        return Err(invalid("missing host"));
    }
    if let Some(port) = port
        && (port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err())
    {
        return Err(invalid("invalid port number"));
    }
    if !secure && !is_loopback_host(host) {
        return Err(invalid(
            "plain http:// is only allowed for loopback hosts (127.0.0.1, [::1], localhost)",
        ));
    }

    Ok(trimmed.trim_end_matches('/').to_owned())
}

/// Returns `true` strictly for `127.0.0.1`, `[::1]`, `::1`, or `localhost` (case-insensitive).
pub fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "[::1]" | "::1") || host.eq_ignore_ascii_case("localhost")
}

/// Validates a model name (trimmed, non-empty, `<= 200` chars, no control characters).
///
/// # Errors
///
/// Returns [`ValidationError::InvalidModel`] when empty, too long, or containing control chars.
pub fn validate_model_name(raw: &str) -> Result<String, ValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ValidationError::InvalidModel {
            reason: "must not be empty",
        });
    }
    if trimmed.chars().count() > MAX_MODEL_LENGTH {
        return Err(ValidationError::InvalidModel {
            reason: "exceeds 200 characters",
        });
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ValidationError::InvalidModel {
            reason: "must not contain control characters",
        });
    }
    Ok(trimmed.to_owned())
}

/// Validates a CLI path override (trimmed, non-empty, `<= 1024` chars, no control characters).
///
/// # Errors
///
/// Returns [`ValidationError::InvalidPath`] when empty, too long, or containing control chars.
pub fn validate_path_override(raw: &str, field: &'static str) -> Result<String, ValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ValidationError::InvalidPath {
            field,
            reason: "must not be empty",
        });
    }
    if trimmed.chars().count() > MAX_PATH_LENGTH {
        return Err(ValidationError::InvalidPath {
            field,
            reason: "exceeds 1024 characters",
        });
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ValidationError::InvalidPath {
            field,
            reason: "must not contain control characters",
        });
    }
    Ok(trimmed.to_owned())
}

fn check_cli_path(
    provider: ProviderKind,
    raw: Option<&str>,
    field: &'static str,
) -> Result<Option<String>, ValidationError> {
    match (provider.takes_cli_paths(), raw) {
        (Takes::No, Some(_)) => Err(ValidationError::UnexpectedPath {
            provider: provider.display_name(),
            field,
        }),
        (_, Some(path)) => validate_path_override(path, field).map(Some),
        (_, None) => Ok(None),
    }
}

fn split_authority(authority: &str) -> Result<(&str, Option<&str>), ValidationError> {
    if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err(ValidationError::InvalidBaseUrl {
                reason: "unterminated IPv6 literal",
            });
        };
        let host = &authority[..=end];
        let rest = &authority[end + 1..];
        if rest.is_empty() {
            return Ok((host, None));
        }
        if let Some(port) = rest.strip_prefix(':') {
            return Ok((host, Some(port)));
        }
        return Err(ValidationError::InvalidBaseUrl {
            reason: "invalid characters after IPv6 literal",
        });
    }
    if authority.contains('[') || authority.contains(']') {
        return Err(ValidationError::InvalidBaseUrl {
            reason: "misplaced bracket in host",
        });
    }
    match authority.split_once(':') {
        Some((host, port)) => Ok((host, Some(port))),
        None => Ok((authority, None)),
    }
}

fn trimmed_opt(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

/// RFC 3986 URL bytes excluding quote characters.
fn is_url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&()*+,;=%".contains(&b)
}

fn sha256_bytes(input: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0_u8; 32]);
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(provider: &str, key: Option<&str>, url: Option<&str>) -> ProviderRequest {
        ProviderRequest {
            provider: provider.to_owned(),
            api_key: key.map(str::to_owned),
            base_url: url.map(str::to_owned),
            model: Some("a-model".to_owned()),
            fast_model: None,
            binary_path: None,
            config_dir: None,
        }
    }

    #[test]
    fn api_key_redacts_debug_and_computes_hint_and_fingerprint() {
        let key = ApiKey::for_provider(ProviderKind::Anthropic, "sk-ant-api03-abcdefgh").unwrap();
        assert_eq!(key.hint(), "efgh");
        assert_eq!(format!("{key:?}"), "ApiKey(<redacted>)");
        assert!(key.matches("sk-ant-api03-abcdefgh"));
        assert!(!key.matches("sk-ant-api03-abcdefgi"));

        let other = ApiKey::for_provider(ProviderKind::Anthropic, "sk-ant-api03-12345678").unwrap();
        assert_eq!(key.fingerprint(), key.clone().fingerprint());
        assert_ne!(key.fingerprint(), other.fingerprint());
        assert!(!key.fingerprint().contains("abcd"));
        assert_eq!(key.fingerprint().len(), 16);
    }

    #[test]
    fn bridge_token_verifies_in_constant_time_and_redacts_debug() {
        let token = BridgeToken::new("bridge-secret-token-1").unwrap();
        assert_eq!(format!("{token:?}"), "BridgeToken(<redacted>)");
        assert!(token.verify("bridge-secret-token-1"));
        assert!(!token.verify("bridge-secret-token-2"));
        assert!(!token.verify("short"));
        assert!(BridgeToken::new("tiny").is_err());
        assert!(BridgeToken::new("has space inside").is_err());
    }

    #[test]
    fn provider_round_trips_and_secret_names() {
        assert_eq!(ProviderKind::Anthropic.secret_name(), "agent-anthropic-key");
        assert_eq!(
            ProviderKind::CustomAnthropic.secret_name(),
            "agent-anthropic-compatible-key"
        );
        for provider in ProviderKind::ALL {
            assert_eq!(ProviderKind::parse(provider.as_str()), Ok(provider));
            let json = serde_json::to_string(&provider).unwrap();
            let back: ProviderKind = serde_json::from_str(&json).unwrap();
            assert_eq!(back, provider);
        }
        assert!(ProviderKind::parse("gemini").is_err());
    }

    #[test]
    fn request_validation_enforces_per_provider_rules() {
        let key = "sk-ant-api03-AbCd_ef-0123456789abcdefXYZ";
        let ok =
            validate_provider_request(&req("anthropic", Some(&format!(" {key}\n")), None)).unwrap();
        assert_eq!(ok.api_key.unwrap().as_str(), key);

        for bad in ["sk-proj-0123456789", "sk-ant-api03 0123456789", "sk-ant!"] {
            assert!(matches!(
                validate_provider_request(&req("anthropic", Some(bad), None)),
                Err(ValidationError::InvalidApiKey { .. })
            ));
        }

        assert!(matches!(
            validate_provider_request(&req("anthropic", None, None)),
            Err(ValidationError::MissingApiKey { .. })
        ));
        assert!(matches!(
            validate_provider_request(&req("anthropic", Some(key), Some("https://proxy.example"))),
            Err(ValidationError::UnexpectedBaseUrl { .. })
        ));
        assert!(matches!(
            validate_provider_request(&req("claude", Some(key), None)),
            Err(ValidationError::UnexpectedApiKey { .. })
        ));
        assert!(matches!(
            validate_provider_request(&req("anthropic-compatible", Some("token-1234"), None)),
            Err(ValidationError::MissingBaseUrl { .. })
        ));

        let local = validate_provider_request(&req(
            "openai-compatible",
            None,
            Some("http://127.0.0.1:8000/v1/"),
        ))
        .unwrap();
        assert_eq!(local.base_url.as_deref(), Some("http://127.0.0.1:8000/v1"));
        assert!(local.api_key.is_none());

        let ipv6 =
            validate_provider_request(&req("ollama", None, Some("http://[::1]:11434/"))).unwrap();
        assert_eq!(ipv6.base_url.as_deref(), Some("http://[::1]:11434"));

        let mut no_model = req("openrouter", Some("sk-or-12345678"), None);
        no_model.model = None;
        assert!(validate_provider_request(&no_model).is_ok());
        assert!(matches!(
            validate_for_save(&no_model),
            Err(ValidationError::MissingModel { .. })
        ));

        let mut odd_model = req("deepseek", Some("sk-0123456789"), None);
        odd_model.fast_model = Some("line\nbreak".to_owned());
        assert!(matches!(
            validate_provider_request(&odd_model),
            Err(ValidationError::InvalidModel { .. })
        ));

        let mut bad_path = req("deepseek", Some("sk-0123456789"), None);
        bad_path.binary_path = Some("/usr/bin/claude".to_owned());
        assert!(matches!(
            validate_provider_request(&bad_path),
            Err(ValidationError::UnexpectedPath { .. })
        ));
    }

    #[test]
    fn base_url_enforces_https_or_loopback() {
        for ok in [
            "https://api.example.com/v1",
            "https://api.example.com/v1/",
            "http://127.0.0.1:8080/v1",
            "http://localhost:11434",
            "http://LOCALHOST:11434/api",
            "http://[::1]:8000/v1",
        ] {
            assert!(validate_base_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "ftp://x.example",
            "not a url",
            "http://10.0.0.5:8000/v1",
            "http://api.example.com/v1",
            "http://127.0.0.1.evil.example/v1",
            "https://x.example/v1?key=1",
            "https://x.example/v1#frag",
            "https://name:pw@[::1]/v1",
            "https://[::1/v1",
            "https://example.com:99999/v1",
        ] {
            assert!(validate_base_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn provider_request_debug_redacts_api_key() {
        let request = req("openai", Some("sk-proj-super-secret"), None);
        let debug = format!("{request:?}");
        assert!(!debug.contains("super-secret"));
        assert!(debug.contains("<redacted>"));
    }
}
