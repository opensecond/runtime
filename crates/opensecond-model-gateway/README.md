# `opensecond-model-gateway`

Zero-I/O model provider gateway for Anthropic-speaking agents and `OpenAI`-compatible endpoints:

- **Provider catalog & secret hygiene** (`config.rs`): validates all 8 supported providers (`claude`, `anthropic`, `deepseek`, `openrouter`, `ollama`, `anthropic-compatible`, `openai`, `openai-compatible`), wraps secrets in zeroized redacted types (`ApiKey`, `BridgeToken`) with SHA-256 fingerprints and constant-time comparison, and enforces `https://` or strict loopback `http://` base URLs.
- **Declarative environment synthesis** (`env.rs`): computes exact environment variable additions and removals (`build_provider_env`, `MODEL_VARS`, `OLLAMA_TOKEN`) without reading or mutating the host environment. Bridged providers never place their upstream API key in the child environment.
- **Pluggable transport seam** (`http.rs`): defines `HttpTransport`, redacted `HttpRequest` (`authorization` and `x-api-key` hidden in `Debug`), `HttpResponse`, and a scripted `MockTransport` for deterministic tests.
- **Transport-agnostic probing** (`probe.rs`): builds `/v1/models` (plus two-step `OpenRouter` `/v1/key` and Ollama `/api/version` >= `0.14`) requests and parses responses via `build_probe_request`, `parse_probe_response`, and `probe_provider`.
- **Anthropic ↔ `OpenAI` wire translator** (`translate/`): translates Anthropic Messages requests (system prompts, multimodal image data URLs via `data-encoding`, documents, tools, `tool_choice`, `tool_use` / `tool_result`, tool name rewriting) into Chat Completions JSON, translates non-streaming replies back, and incrementally streams `OpenAI` SSE bytes into Anthropic SSE events via `StreamTranslator` (handling partial UTF-8/lines, multi-tool calls, optional reasoning deltas, errors, and `[DONE]`).

## Reading order

| Step | File | What it defines |
| --- | --- | --- |
| 1 | [`src/error.rs`](src/error.rs) | `#[non_exhaustive]` typed error enums with no secret leakage |
| 2 | [`src/config.rs`](src/config.rs) | `ProviderKind`, `ApiKey`, `BridgeToken`, and URL/key/model/path validation |
| 3 | [`src/env.rs`](src/env.rs) | `ProviderEnv`, `BridgeEndpoint`, `MODEL_VARS`, `OLLAMA_TOKEN`, and `build_provider_env` |
| 4 | [`src/http.rs`](src/http.rs) | `HttpTransport`, `Method`, redacted `HttpRequest`, `HttpResponse`, and `MockTransport` |
| 5 | [`src/probe.rs`](src/probe.rs) | `ANTHROPIC_VERSION`, `OLLAMA_SINCE`, `ProbeTarget`, `ModelInfo`, `ProbeOutcome`, and `probe_provider` |
| 6 | [`src/translate/request.rs`](src/translate/request.rs) | `MessagesRequest`, `ToolNames`, `Dialect`, `encode_image_data_url`, `translate_request`, and `estimate_tokens` |
| 7 | [`src/translate/reply.rs`](src/translate/reply.rs) | `stop_reason`, `translate_usage`, `parse_tool_input`, `ReplyOptions`, and `translate_reply` |
| 8 | [`src/translate/stream.rs`](src/translate/stream.rs) | `SseEvent` and incremental `StreamTranslator` |

Then read [`docs/CONCEPTS.md`](docs/CONCEPTS.md) for wire and state-machine invariants, [`docs/ADR-0001-model-gateway.md`](docs/ADR-0001-model-gateway.md) for architectural trade-offs, and run [`examples/walkthrough.rs`](examples/walkthrough.rs) with `cargo run -p opensecond-model-gateway --example walkthrough`.

## Minimal snippet

```rust
use opensecond_model_gateway::{
    Dialect, MessagesRequest, ProviderKind, ProviderRequest, ToolNames,
    translate_reply, translate_request, validate_for_save,
};
use serde_json::json;

let config = validate_for_save(&ProviderRequest {
    provider: ProviderKind::OpenAi.as_str().to_owned(),
    api_key: Some("sk-proj-example-key-1234".to_owned()),
    base_url: None,
    model: Some("gpt-test".to_owned()),
    fast_model: None,
    binary_path: None,
    config_dir: None,
})?;
assert!(config.provider.is_bridged());

let request: MessagesRequest = serde_json::from_value(json!({
    "model": "claude-sonnet-5-5",
    "max_tokens": 128,
    "messages": [{ "role": "user", "content": "Hello" }],
}))?;
let outbound = translate_request(&request, "gpt-test", Dialect::OpenAi)?;
assert_eq!(outbound["max_completion_tokens"], 128);

let reply = translate_reply(
    &json!({
        "choices": [{ "finish_reason": "stop", "message": { "role": "assistant", "content": "Hi!" } }],
        "usage": { "prompt_tokens": 8, "completion_tokens": 2 },
    }),
    "msg_1",
    "gpt-test",
    &ToolNames::of(&request),
);
assert_eq!(reply["stop_reason"], "end_turn");
# Ok::<(), Box<dyn std::error::Error>>(())
```

## What it doesn't do

- **Zero I/O, zero sockets, zero async runtime.** It never depends on `tokio`, `reqwest`, `axum`, or a database crate. Hosts supply an `HttpTransport`, bind their own loopback HTTP listener, and spawn agent CLIs with the synthesized `ProviderEnv`.
- **No secret persistence or random token generation.** Callers generate cryptographically random `BridgeToken` values and store `ApiKey` material in their own secret store.
- **No redirect following or network timeout enforcement.** Host `HttpTransport` implementations must disable cross-host redirects and enforce request/stream deadlines.
- **No cryptographic thinking signatures.** `reasoning_content` from Chat Completions endpoints is dropped by default because Anthropic signed `thinking` blocks cannot be fabricated; callers may opt in to unsigned reasoning blocks/deltas explicitly.
