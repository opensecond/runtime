# ADR-0001: Zero-I/O Model Gateway and Pluggable Transport

## Status

Accepted

## Context

Agents built around Anthropic's Messages API often need to run against non-Anthropic providers: Anthropic-compatible endpoints (`DeepSeek`, `OpenRouter`, local Ollama `0.14+`, custom gateways) and `OpenAI` Chat Completions endpoints (`OpenAI`, vLLM, LM Studio, Groq, Together). Previously, wire translation, provider validation, environment synthesis, and `/v1/models` probing lived directly inside a server binary coupled to `axum`, `reqwest`, `tokio`, and a database crate.

That coupling made the protocol logic hard to reuse across runtimes, impossible to fuzz or property-test without HTTP fixtures, and easy to accidentally leak secrets from if logging or error formatting changed.

## Decision

1. **Zero-I/O core with existing workspace dependencies only.** `opensecond-model-gateway` depends exclusively on `data-encoding`, `serde`, `serde_json`, `sha2`, `subtle`, `thiserror`, and `zeroize`. It performs no socket I/O, reads no environment variables, uses no ambient clock or RNG, and avoids all `unsafe` code and runtime panics.
2. **Pluggable `HttpTransport` trait.** Provider probing builds plain `HttpRequest` values and parses plain `HttpResponse` values. Callers supply their own HTTP client (and must disable cross-host redirects). A deterministic `MockTransport` and minimal `block_on` helper live in `http.rs` for dependency-free testing.
3. **Pure declarative `ProviderEnv`.** Environment synthesis returns an explicit struct describing variables to set, exact names to remove, and prefixes to remove, never mutating the process environment. Bridged providers receive only the loopback bridge URL and a per-launch `BridgeToken`.
4. **Strict HTTPS-or-loopback base URL policy.** `validate_base_url` requires `https://` for remote hosts and restricts plain `http://` to `127.0.0.1`, `[::1]`, and `localhost`, matching `opensecond-provisioner`'s credential safety posture.
5. **Opt-in unsigned reasoning translation.** `reasoning_content` is dropped by default in both `translate_reply` and `StreamTranslator` to preserve strict Anthropic signed-thinking compatibility, while `ReplyOptions::include_reasoning` and `StreamTranslator::with_forward_reasoning` let callers surface reasoning blocks/deltas when targeting UIs or clients that accept unsigned thinking.

## Rejected Alternatives

- **Embedding `reqwest` + `axum` inside this crate.** Rejected because it pulls in a full async runtime and TLS stack, prevents reuse from sync or alternate runtimes, and complicates deterministic testing.
- **Allowing plain `http://` to arbitrary private RFC 1918 IPs.** Rejected because it risks transmitting API keys unencrypted over shared networks and makes URL policy inconsistent with other `opensecond` crates.
- **Buffering entire SSE streams to reorder interleaved tool calls.** Rejected because it defeats streaming latency and requires unbounded memory on long tool outputs; failing loudly with a terminal `error` event preserves Anthropic protocol correctness and bounded latency.

## Consequences

- Every validation rule, env mapping, probe flow, and SSE chunk boundary can be verified deterministically with unit, integration, and `proptest` suites without opening a socket.
- Hosts remain responsible for CSPRNG token generation, secret storage, redirect-safe HTTP execution, loopback listener lifecycle, timeout enforcement, and TLS termination for remote or LAN endpoints.
