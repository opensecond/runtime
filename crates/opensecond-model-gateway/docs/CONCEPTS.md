# Concepts & Invariants

`opensecond-model-gateway` isolates protocol translation, credential handling, environment synthesis, and `/v1/models` probing from HTTP servers, async runtimes, and persistent storage.

## 1. Secret-Handling Invariants

- **Zeroized storage:** `ApiKey` and `BridgeToken` wrap `Zeroizing<String>` and store their precomputed `SHA-256` digest in `Zeroizing<[u8; 32]>`. Both are wiped on drop.
- **Redacted `Debug` everywhere:**
  - `ApiKey` prints `ApiKey(<redacted>)`.
  - `BridgeToken` prints `BridgeToken(<redacted>)`.
  - `ProviderRequest` prints `api_key: Some("<redacted>")`.
  - `ProviderEnv` prints variable **names** only, never values.
  - `HttpRequest` redacts `authorization` and `x-api-key` headers (case-insensitively) and prints `body_bytes` instead of raw body text.
  - No variant of `ValidationError`, `TranslationError`, `ProbeError`, `TransportError`, or `GatewayError` embeds a key, token, or header value.
- **Constant-time comparison:** `ApiKey::matches`, `BridgeToken::verify`, and `PartialEq` on both types compare `SHA-256` digests with `subtle::ConstantTimeEq`. Hashing both inputs prevents leaking secret length or prefix bytes through timing.
- **Bridge key isolation:** For bridged providers (`openai`, `openai-compatible`), `build_provider_env` never emits the upstream `ApiKey`. Only the loopback `BridgeEndpoint`'s URL and ephemeral `BridgeToken` reach the child process.
- **Transport-layer URL restriction:** `validate_base_url` accepts `https://` for any valid host and permits plain `http://` strictly for loopback literals (`127.0.0.1`, `[::1]`, `localhost`). Queries, fragments, embedded credentials, and non-URL bytes are rejected.

## 2. First-Principles Wire Translation Model

Anthropic's Messages API and `OpenAI`'s Chat Completions API differ in four structural ways:

1. **System prompt placement:** Anthropic places `system` at the top level (string or text blocks). `translate_request` joins text blocks with `\n\n` and emits a leading `{"role": "system"}` message.
2. **Tool results and multimodal content:** Anthropic puts `tool_result` blocks inside a `user` message alongside user text/images. Chat Completions requires separate `{"role": "tool", "tool_call_id": ...}` messages immediately after the assistant's `tool_calls`. `translate_request` emits all `tool` messages first, prefixes `Error: ` when `is_error` is `true`, and moves any images returned by tools into a trailing `user` message.
3. **Dialect differences & limits:** `Dialect::OpenAi` emits `max_completion_tokens`; `Dialect::Compatible` emits `max_tokens`. Stop sequences are capped at `MAX_STOP_SEQUENCES` (`4`). Streaming requests always include `stream_options: { include_usage: true }`.
4. **Tool name rewriting:** `OpenAI` requires tool names matching `[A-Za-z0-9_-]{1,64}`. Non-conforming names (for example long MCP server names or dotted names) are sanitized, truncated, and suffixed with a 6-byte `SHA-256` URL-safe base64 hash. `ToolNames` stores the reverse mapping so replies and streamed `tool_use` blocks restore the original Anthropic name.

## 3. Anthropic vs `OpenAI` SSE State-Machine Invariants

`StreamTranslator` maintains a strict sequential block model matching Anthropic's Messages SSE protocol:

- **Byte-boundary and UTF-8 safety:** `feed(&[u8])` appends raw bytes to an internal `Vec<u8>` buffer and only decodes complete `\n`-terminated lines. Because UTF-8 continuation bytes (`0x80..=0xBF`) never equal `b'\n'` (`0x0A`), a multi-byte character split across arbitrary `feed()` chunk sizes decodes cleanly without replacement characters.
- **Lifecycle ordering:**
  1. `start()` emits `message_start` and `ping`.
  2. At most one content block (`thinking`, `text`, or `tool_use`) is open at any moment. Opening a different block emits `content_block_stop` for the previous block first.
  3. On `data: [DONE]` (or EOF after `finish_reason` was observed), the open block closes, `message_delta` emits `stop_reason` + `usage`, `message_stop` fires, and `is_done()` becomes `true`.
- **Fail-closed error paths:** Once an error occurs, `done` becomes `true`, a terminal `error` event is emitted, and `message_stop` is **never** emitted:
  - Interleaved `tool_calls` (arguments arriving for a call whose block is no longer open).
  - Tool call reaching stream end without a function name.
  - Upstream SSE chunk carrying a non-null `error` object (`rate_limit_error` when the message mentions rate limiting, `api_error` otherwise).
  - EOF before any `finish_reason` or `[DONE]`.
- **Idempotence after completion:** Any `feed()` or `end()` calls after `is_done()` return an empty `Vec` and never panic.
- **Reasoning blocks:** `reasoning_content` / `reasoning` deltas are dropped by default because Chat Completions endpoints do not provide Anthropic thinking signatures. Opting in with `with_forward_reasoning(true)` emits contiguous `thinking` blocks with `thinking_delta` events.

## 4. Provider Probing Model

- `claude` emits no HTTP request because only the local CLI can validate its login.
- `anthropic` sends `x-api-key` + `anthropic-version: 2023-06-01` to `/v1/models?limit=1000`.
- `anthropic-compatible` sends `Authorization: Bearer` + `anthropic-version: 2023-06-01`; HTTP `404` counts as accepted with an empty model list.
- `openrouter` checks `/v1/key` first (since its `/v1/models` list is public) before fetching `/v1/models`.
- `ollama` checks `/api/version` against `OLLAMA_SINCE` (`0.14`) before fetching `/api/tags`.
- `deepseek`, `openai`, and `openai-compatible` query `<base>/models` with an optional bearer token.

## Where Assumptions Stop Holding

- **Cross-host redirects:** `HttpTransport` implementations must refuse redirects across hosts; this crate cannot inspect redirect chains after handing off `HttpRequest`.
- **Plain-HTTP LAN servers:** `validate_base_url` rejects plain `http://` to non-loopback hosts (such as `http://10.0.0.5:8000/v1`). Local LAN servers without TLS must be reached through TLS termination or a loopback tunnel.
- **Interleaved parallel tool streaming:** Anthropic's block-sequential SSE format cannot retroactively append deltas to a closed `tool_use` block. Endpoints that interleave deltas across multiple tool indices fail loudly with `api_error`.
- **Approximate token counting:** `estimate_tokens` uses a deterministic 1-token-per-4-characters heuristic because Chat Completions has no standard token-counting route.
- **Token entropy and lifecycle:** Callers must generate `BridgeToken` values from a CSPRNG and revoke them when the child CLI exits.
