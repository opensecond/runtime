//! Transport-agnostic `/v1/models` health probing and model discovery codecs.
//!
//! | Provider | Request(s) | Auth header |
//! | --- | --- | --- |
//! | `claude` | none (CLI checks its own login) | — |
//! | `anthropic` | `GET <base>/v1/models?limit=1000` | `x-api-key` + `anthropic-version` |
//! | `anthropic-compatible` | `GET <base>/v1/models?limit=1000` (`404` = accepted, empty list) | `Authorization: Bearer` + `anthropic-version` |
//! | `deepseek` | `GET <base>/models` | `Authorization: Bearer` |
//! | `openrouter` | `GET <base>/v1/key`, then `GET <base>/v1/models` | `Authorization: Bearer` |
//! | `ollama` | `GET <base>/api/version` (`>= 0.14`), then `GET <base>/api/tags` | none |
//! | `openai`, `openai-compatible` | `GET <base>/models` | `Authorization: Bearer` (when set) |

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{ApiKey, ProviderKind, ValidatedProviderConfig, validate_base_url};
use crate::error::{ProbeError, ValidationError};
use crate::http::{HttpRequest, HttpResponse, HttpTransport};

/// Anthropic Messages API version sent on Anthropic and Anthropic-compatible probes.
pub const ANTHROPIC_VERSION: &str = "2023-06-01";

/// Minimum Ollama version that exposes Anthropic's Messages API.
pub const OLLAMA_SINCE: &str = "0.14";

/// Default Anthropic API base URL when no custom endpoint is supplied.
pub const DEFAULT_ANTHROPIC_URL: &str = "https://api.anthropic.com";

/// Recommended probe timeout in seconds for host transports.
pub const PROBE_TIMEOUT_SECS: u64 = 15;

/// Recommended maximum probe response body size in bytes (16 MiB for large catalogs).
pub const PROBE_BODY_LIMIT: usize = 16 << 20;

/// Target describing which provider to probe, where to reach it, and with what credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeTarget {
    /// Provider kind.
    pub provider: ProviderKind,
    /// Optional base URL override (defaults to the provider's standard endpoint).
    pub base_url: Option<String>,
    /// Optional validated API key.
    pub api_key: Option<ApiKey>,
}

impl ProbeTarget {
    /// Builds a probe target directly.
    pub fn new(provider: ProviderKind, base_url: Option<String>, api_key: Option<ApiKey>) -> Self {
        Self {
            provider,
            base_url,
            api_key,
        }
    }

    /// Derives a probe target from a [`ValidatedProviderConfig`].
    pub fn from_config(config: &ValidatedProviderConfig) -> Self {
        Self {
            provider: config.provider,
            base_url: config.base_url.clone(),
            api_key: config.api_key.clone(),
        }
    }

    fn resolved_base(&self) -> Result<String, ValidationError> {
        let raw = self
            .base_url
            .as_deref()
            .or_else(|| self.provider.default_url())
            .or_else(|| (self.provider == ProviderKind::Anthropic).then_some(DEFAULT_ANTHROPIC_URL))
            .ok_or(ValidationError::MissingBaseUrl {
                provider: self.provider.display_name(),
            })?;
        validate_base_url(raw)
    }
}

/// One model advertised by a provider's discovery endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ModelInfo {
    /// Wire model identifier passed in requests.
    pub id: String,
    /// Optional human-readable display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// Outcome of probing a provider through [`probe_provider`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Provider accepted the request and advertised these models (may be empty).
    Accepted(Vec<ModelInfo>),
    /// Provider rejected credentials (`401` or `403`).
    Refused {
        /// HTTP status returned by the provider.
        status: u16,
    },
    /// Provider version is too old to speak the required API (Ollama `< 0.14`).
    TooOld {
        /// Reported version string.
        version: String,
        /// Minimum required version string.
        required: &'static str,
    },
    /// Provider could not be reached or answered unexpectedly.
    Unreachable(String),
}

/// Builds the initial probe [`HttpRequest`] for `target`.
///
/// Returns `Ok(None)` for [`ProviderKind::Claude`], which can only be verified by the CLI itself.
///
/// # Errors
///
/// Returns [`ValidationError`] when a required base URL is missing or invalid.
pub fn build_probe_request(target: &ProbeTarget) -> Result<Option<HttpRequest>, ValidationError> {
    if target.provider == ProviderKind::Claude {
        return Ok(None);
    }
    let base = target.resolved_base()?;
    let request = match target.provider {
        ProviderKind::Claude => return Ok(None),
        ProviderKind::Anthropic => {
            let mut req = HttpRequest::get(format!("{base}/v1/models?limit=1000"))
                .with_header("anthropic-version", ANTHROPIC_VERSION);
            if let Some(key) = &target.api_key {
                req = req.with_header("x-api-key", key.as_str());
            }
            req
        }
        ProviderKind::CustomAnthropic => {
            let mut req = HttpRequest::get(format!("{base}/v1/models?limit=1000"))
                .with_header("anthropic-version", ANTHROPIC_VERSION);
            if let Some(key) = &target.api_key {
                req = req.with_bearer(key.as_str());
            }
            req
        }
        ProviderKind::OpenRouter => {
            let mut req = HttpRequest::get(format!("{base}/v1/key"));
            if let Some(key) = &target.api_key {
                req = req.with_bearer(key.as_str());
            }
            req
        }
        ProviderKind::Ollama => HttpRequest::get(format!("{base}/api/version")),
        ProviderKind::DeepSeek | ProviderKind::OpenAi | ProviderKind::CustomOpenAi => {
            let mut req = HttpRequest::get(format!("{base}/models"));
            if let Some(key) = &target.api_key {
                req = req.with_bearer(key.as_str());
            }
            req
        }
    };
    Ok(Some(request))
}

/// Builds the follow-up model-listing request for `OpenRouter` after `/v1/key` succeeds.
///
/// # Errors
///
/// Returns [`ValidationError`] when the base URL is missing or invalid.
pub fn build_openrouter_models_request(
    target: &ProbeTarget,
) -> Result<HttpRequest, ValidationError> {
    let base = target.resolved_base()?;
    let mut req = HttpRequest::get(format!("{base}/v1/models"));
    if let Some(key) = &target.api_key {
        req = req.with_bearer(key.as_str());
    }
    Ok(req)
}

/// Builds the follow-up model-listing request for Ollama after `/api/version` passes.
///
/// # Errors
///
/// Returns [`ValidationError`] when the base URL is missing or invalid.
pub fn build_ollama_tags_request(target: &ProbeTarget) -> Result<HttpRequest, ValidationError> {
    let base = target.resolved_base()?;
    Ok(HttpRequest::get(format!("{base}/api/tags")))
}

/// Parses a model-listing [`HttpResponse`] for `provider`.
///
/// For [`ProviderKind::CustomAnthropic`], HTTP `404` is treated as accepted with an empty model
/// list (many gateways do not expose a model catalog endpoint).
///
/// # Errors
///
/// Returns [`ProbeError`] on authentication failure, unexpected status, or invalid JSON shape.
pub fn parse_probe_response(
    provider: ProviderKind,
    response: &HttpResponse,
) -> Result<Vec<ModelInfo>, ProbeError> {
    if provider == ProviderKind::CustomAnthropic && response.status == 404 {
        return Ok(Vec::new());
    }
    let body = check_status_and_json(provider, response)?;
    parse_models_value(provider, &body).ok_or(ProbeError::InvalidResponse {
        provider: provider.display_name(),
        reason: "expected a JSON model list",
    })
}

/// Parses Ollama's `/api/version` response and checks it meets [`OLLAMA_SINCE`].
///
/// # Errors
///
/// Returns [`ProbeError`] on non-2xx status, invalid JSON, or a version older than
/// [`OLLAMA_SINCE`].
pub fn parse_ollama_version(response: &HttpResponse) -> Result<String, ProbeError> {
    let body = check_status_and_json(ProviderKind::Ollama, response)?;
    let version = body
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    if !version_at_least(&version, OLLAMA_SINCE) {
        return Err(ProbeError::TooOld {
            provider: ProviderKind::Ollama.display_name(),
            version,
            required: OLLAMA_SINCE,
        });
    }
    Ok(version)
}

/// Executes the full probe flow (including two-step checks for `OpenRouter` and Ollama) over
/// `transport`.
pub async fn probe_provider<T: HttpTransport>(transport: &T, target: &ProbeTarget) -> ProbeOutcome {
    let initial = match build_probe_request(target) {
        Ok(Some(req)) => req,
        Ok(None) => return ProbeOutcome::Accepted(Vec::new()),
        Err(err) => return ProbeOutcome::Unreachable(err.to_string()),
    };

    let response = match transport.send(initial).await {
        Ok(resp) => resp,
        Err(err) => return ProbeOutcome::Unreachable(err.to_string()),
    };

    match target.provider {
        ProviderKind::OpenRouter => {
            if let Err(err) = check_status_and_json(ProviderKind::OpenRouter, &response) {
                return outcome_from_error(err);
            }
            let models_req = match build_openrouter_models_request(target) {
                Ok(req) => req,
                Err(err) => return ProbeOutcome::Unreachable(err.to_string()),
            };
            match transport.send(models_req).await {
                Ok(resp) => match parse_probe_response(ProviderKind::OpenRouter, &resp) {
                    Ok(models) => ProbeOutcome::Accepted(models),
                    Err(err) => outcome_from_error(err),
                },
                Err(err) => ProbeOutcome::Unreachable(err.to_string()),
            }
        }
        ProviderKind::Ollama => {
            if let Err(err) = parse_ollama_version(&response) {
                return outcome_from_error(err);
            }
            let tags_req = match build_ollama_tags_request(target) {
                Ok(req) => req,
                Err(err) => return ProbeOutcome::Unreachable(err.to_string()),
            };
            match transport.send(tags_req).await {
                Ok(resp) => match parse_probe_response(ProviderKind::Ollama, &resp) {
                    Ok(models) => ProbeOutcome::Accepted(models),
                    Err(err) => outcome_from_error(err),
                },
                Err(err) => ProbeOutcome::Unreachable(err.to_string()),
            }
        }
        provider => match parse_probe_response(provider, &response) {
            Ok(models) => ProbeOutcome::Accepted(models),
            Err(err) => outcome_from_error(err),
        },
    }
}

/// Compares dotted numeric version strings (ignoring `-rc` / `+build` suffixes).
///
/// Unparseable version strings return `false`.
pub fn version_at_least(version: &str, since: &str) -> bool {
    let parse_parts = |text: &str| -> Option<Vec<u64>> {
        text.split(['-', '+'])
            .next()?
            .split('.')
            .map(|part| part.parse().ok())
            .collect()
    };
    match (parse_parts(version), parse_parts(since)) {
        (Some(v), Some(s)) => v >= s,
        _ => false,
    }
}

fn check_status_and_json(
    provider: ProviderKind,
    response: &HttpResponse,
) -> Result<Value, ProbeError> {
    if matches!(response.status, 401 | 403) {
        return Err(ProbeError::Refused {
            provider: provider.display_name(),
            status: response.status,
        });
    }
    if !response.is_success() {
        return Err(ProbeError::UnexpectedStatus {
            provider: provider.display_name(),
            status: response.status,
        });
    }
    response.json().map_err(|_| ProbeError::InvalidResponse {
        provider: provider.display_name(),
        reason: "response body is not valid JSON",
    })
}

fn parse_models_value(provider: ProviderKind, body: &Value) -> Option<Vec<ModelInfo>> {
    let (list_key, id_key, name_key) = match provider {
        ProviderKind::Ollama => ("models", "name", None),
        ProviderKind::Anthropic | ProviderKind::CustomAnthropic => {
            ("data", "id", Some("display_name"))
        }
        ProviderKind::OpenRouter => ("data", "id", Some("name")),
        ProviderKind::Claude
        | ProviderKind::DeepSeek
        | ProviderKind::OpenAi
        | ProviderKind::CustomOpenAi => ("data", "id", None),
    };
    let items = body.get(list_key)?.as_array()?;
    Some(
        items
            .iter()
            .filter_map(|item| {
                let id = item.get(id_key)?.as_str()?.to_owned();
                let display_name = name_key
                    .and_then(|key| item.get(key))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                Some(ModelInfo { id, display_name })
            })
            .collect(),
    )
}

fn outcome_from_error(err: ProbeError) -> ProbeOutcome {
    match err {
        ProbeError::Refused { status, .. } => ProbeOutcome::Refused { status },
        ProbeError::TooOld {
            version, required, ..
        } => ProbeOutcome::TooOld { version, required },
        other => ProbeOutcome::Unreachable(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{Method, MockTransport, block_on};

    #[test]
    fn parses_model_lists_for_each_provider_shape() {
        let anthropic = HttpResponse::new(
            200,
            r#"{"data":[{"id":"claude-sonnet-5-5","display_name":"Claude Sonnet 5.5"}]}"#,
        );
        assert_eq!(
            parse_probe_response(ProviderKind::Anthropic, &anthropic).unwrap(),
            vec![ModelInfo {
                id: "claude-sonnet-5-5".to_owned(),
                display_name: Some("Claude Sonnet 5.5".to_owned()),
            }]
        );

        let ollama = HttpResponse::new(
            200,
            r#"{"models":[{"name":"qwen3-coder:latest","size":1},{"size":2}]}"#,
        );
        assert_eq!(
            parse_probe_response(ProviderKind::Ollama, &ollama).unwrap(),
            vec![ModelInfo {
                id: "qwen3-coder:latest".to_owned(),
                display_name: None,
            }]
        );

        let custom_404 = HttpResponse::new(404, "");
        assert_eq!(
            parse_probe_response(ProviderKind::CustomAnthropic, &custom_404).unwrap(),
            vec![]
        );

        let bad_json = HttpResponse::new(200, "<html>");
        assert!(matches!(
            parse_probe_response(ProviderKind::OpenAi, &bad_json),
            Err(ProbeError::InvalidResponse { .. })
        ));
    }

    #[test]
    fn ollama_version_comparison_matches_threshold() {
        for (version, ok) in [
            ("0.14.0", true),
            ("0.14", true),
            ("0.15.1-rc2", true),
            ("1.0.0", true),
            ("0.13.9", false),
            ("0.9", false),
            ("", false),
            ("dev", false),
        ] {
            assert_eq!(version_at_least(version, OLLAMA_SINCE), ok, "{version}");
        }
    }

    #[test]
    fn probe_provider_handles_two_step_openrouter_and_ollama_flows() {
        let mock = MockTransport::new();
        mock.on(
            Method::Get,
            "/api/v1/key",
            200,
            r#"{"data":{"label":"ok"}}"#,
        )
        .on(
            Method::Get,
            "/api/v1/models",
            200,
            r#"{"data":[{"id":"z-ai/glm-5","name":"GLM 5"}]}"#,
        );
        let target = ProbeTarget::new(
            ProviderKind::OpenRouter,
            None,
            Some(ApiKey::new("sk-or-123456").unwrap()),
        );
        let outcome = block_on(probe_provider(&mock, &target));
        assert_eq!(
            outcome,
            ProbeOutcome::Accepted(vec![ModelInfo {
                id: "z-ai/glm-5".to_owned(),
                display_name: Some("GLM 5".to_owned()),
            }])
        );

        let ollama_old = MockTransport::new();
        ollama_old.on(Method::Get, "/api/version", 200, r#"{"version":"0.13.5"}"#);
        let ollama_target = ProbeTarget::new(ProviderKind::Ollama, None, None);
        assert_eq!(
            block_on(probe_provider(&ollama_old, &ollama_target)),
            ProbeOutcome::TooOld {
                version: "0.13.5".to_owned(),
                required: OLLAMA_SINCE,
            }
        );

        let claude_target = ProbeTarget::new(ProviderKind::Claude, None, None);
        assert_eq!(
            block_on(probe_provider(&ollama_old, &claude_target)),
            ProbeOutcome::Accepted(vec![])
        );
    }

    #[test]
    fn build_probe_request_sets_expected_auth_headers() {
        let anthropic = ProbeTarget::new(
            ProviderKind::Anthropic,
            None,
            Some(ApiKey::for_provider(ProviderKind::Anthropic, "sk-ant-12345678").unwrap()),
        );
        let req = build_probe_request(&anthropic).unwrap().unwrap();
        assert_eq!(req.header("anthropic-version"), Some(ANTHROPIC_VERSION));
        assert_eq!(req.header("x-api-key"), Some("sk-ant-12345678"));
        assert!(req.url.starts_with(DEFAULT_ANTHROPIC_URL));

        let openai = ProbeTarget::new(
            ProviderKind::OpenAi,
            None,
            Some(ApiKey::new("sk-proj-12345678").unwrap()),
        );
        let req = build_probe_request(&openai).unwrap().unwrap();
        assert_eq!(req.header("authorization"), Some("Bearer sk-proj-12345678"));
        assert_eq!(req.url, "https://api.openai.com/v1/models");
    }
}
