//! Zero-I/O model provider gateway for Anthropic-speaking agents and `OpenAI`-compatible
//! endpoints.
//!
//! This crate isolates all pure protocol translation, secret handling, provider configuration
//! validation, environment synthesis, and `/v1/models` probe codecs from HTTP clients, async
//! runtimes, and databases.
//!
//! # Reading order
//!
//! 1. [`error`] — `#[non_exhaustive]` typed errors with no secret leakage.
//! 2. [`config`] — [`ProviderKind`], redacted/zeroized [`ApiKey`] and [`BridgeToken`], and pure
//!    URL/key/model/path validation.
//! 3. [`mod@env`] — pure environment variable synthesis ([`build_provider_env`]) for direct,
//!    compatible, Ollama, and loopback-bridged launches.
//! 4. [`http`] — pluggable zero-I/O [`HttpTransport`] seam, redacted [`HttpRequest`],
//!    [`HttpResponse`], and [`MockTransport`].
//! 5. [`probe`] — `/v1/models` request builders, response parsers, and [`probe_provider`].
//! 6. [`translate`] — Anthropic Messages ↔ `OpenAI` Chat Completions request, reply, and
//!    incremental SSE [`StreamTranslator`].
//!
//! # Minimal example
//!
//! ```
//! use opensecond_model_gateway::{
//!     Dialect, MessagesRequest, ProviderKind, ProviderRequest, ToolNames,
//!     build_provider_env, translate_reply, translate_request, validate_for_save,
//! };
//! use serde_json::json;
//!
//! let config = validate_for_save(&ProviderRequest {
//!     provider: ProviderKind::OpenAi.as_str().to_owned(),
//!     api_key: Some("sk-proj-example-key-1234".to_owned()),
//!     base_url: None,
//!     model: Some("gpt-test".to_owned()),
//!     fast_model: None,
//!     binary_path: None,
//!     config_dir: None,
//! })?;
//! assert!(config.provider.is_bridged());
//! assert!(build_provider_env(&config, None).is_none()); // requires a loopback BridgeEndpoint
//!
//! let request: MessagesRequest = serde_json::from_value(json!({
//!     "model": "claude-sonnet-5-5",
//!     "max_tokens": 128,
//!     "messages": [{ "role": "user", "content": "Hello" }],
//! }))?;
//! let translated = translate_request(&request, "gpt-test", Dialect::OpenAi)?;
//! assert_eq!(translated["max_completion_tokens"], 128);
//!
//! let reply = translate_reply(
//!     &json!({
//!         "choices": [{
//!             "finish_reason": "stop",
//!             "message": { "role": "assistant", "content": "Hi there!" },
//!         }],
//!         "usage": { "prompt_tokens": 10, "completion_tokens": 4 },
//!     }),
//!     "msg_1",
//!     "gpt-test",
//!     &ToolNames::of(&request),
//! );
//! assert_eq!(reply["stop_reason"], "end_turn");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod config;
pub mod env;
pub mod error;
pub mod http;
pub mod probe;
pub mod translate;

pub use config::{
    ANTHROPIC_KEY_PREFIX, ApiKey, BridgeToken, KEY_LENGTH_RANGE, MAX_BASE_URL_LENGTH,
    MAX_KEY_LENGTH, MAX_MODEL_LENGTH, MAX_PATH_LENGTH, MIN_KEY_LENGTH, ProviderKind,
    ProviderRequest, ValidatedProviderConfig, is_loopback_host, validate_api_key,
    validate_base_url, validate_for_save, validate_model_name, validate_path_override,
    validate_provider_request,
};
pub use env::{
    ANTHROPIC_PREFIX, API_KEY_VAR, AUTH_TOKEN_VAR, BASE_URL_VAR, BridgeEndpoint,
    CLAUDE_CONFIG_DIR_VAR, ELSEWHERE_VARS, LOGIN_TOKEN_VAR, MODEL_VARS, OLLAMA_TOKEN, ProviderEnv,
    build_provider_env,
};
pub use error::{GatewayError, ProbeError, TranslationError, TransportError, ValidationError};
pub use http::{HttpRequest, HttpResponse, HttpTransport, Method, MockTransport, block_on};
pub use probe::{
    ANTHROPIC_VERSION, DEFAULT_ANTHROPIC_URL, ModelInfo, OLLAMA_SINCE, PROBE_BODY_LIMIT,
    PROBE_TIMEOUT_SECS, ProbeOutcome, ProbeTarget, build_ollama_tags_request,
    build_openrouter_models_request, build_probe_request, parse_ollama_version,
    parse_probe_response, probe_provider, version_at_least,
};
pub use translate::{
    Block, Content, Dialect, MAX_STOP_SEQUENCES, MAX_TOOL_NAME_LEN, Message, MessagesRequest,
    ReplyOptions, Role, Source, SseEvent, StreamTranslator, Tool, ToolChoice, ToolNames,
    encode_image_data_url, estimate_tokens, parse_tool_input, stop_reason, tool_call_id,
    translate_reply, translate_reply_with_options, translate_request, translate_usage,
};
