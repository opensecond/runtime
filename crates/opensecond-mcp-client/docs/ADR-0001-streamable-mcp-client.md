# ADR-0001: Zero-I/O, Generic Streamable HTTP MCP Client

## Status

Accepted

## Context

Multiple services need to call MCP tools exposed over Streamable HTTP (JSON-RPC 2.0 with optional SSE responses, `Mcp-Session-Id` negotiation, and bearer authentication). Coupling that logic to a specific HTTP client (`reqwest`), async runtime (`tokio`), config file path, or application's tool names makes it hard to reuse, hard to test deterministically, and easy for framing bugs or secret leaks to sneak into unrelated crates.

## Decision

1. **Zero-I/O core with a pluggable `McpHttpTransport` trait.** The crate depends only on `serde`, `serde_json`, `thiserror`, and `zeroize`. Callers provide any async HTTP transport returning `impl Future<Output = Result<HttpResponse, TransportError>> + Send`, matching the repository's transport seam pattern.
2. **100% generic tool invocations.** No application- or vendor-specific tool names, argument builders, or response schemas live inside this crate. Callers pass any tool name and `serde_json::Value` arguments, and deserialize tool results into their own `DeserializeOwned` structs via `decode_tool_result` or `call_tool_typed`.
3. **Strict error separation.** Transport failures (`McpError::Transport`), non-2xx HTTP statuses (`McpError::HttpStatus`), protocol/framing and JSON-RPC `error` objects (`McpError::Protocol`), and tool refusals with `isError: true` (`McpError::ToolRefused`) are distinct types instead of being collapsed into a single error string.
4. **Single automatic re-initialize strictly on HTTP `404`.** Per the Streamable HTTP MCP specification (`2025-06-18`), `404` signals an unknown or expired session. Retrying once recovers cleanly from server restarts without risking infinite retry loops or masking real `400 Bad Request` errors.
5. **Pure text `NAME=TOKEN` parsing with `Zeroizing<String>`.** Rather than reading files directly, `parse_token_lines` parses already-loaded text into `TokenMap`, and callers can rotate credentials at runtime with `McpSessionClient::set_bearer_token`.

## Rejected Alternatives

- **Bundling `reqwest` and `tokio`:** would drag heavy runtime and TLS dependencies into a foundational crate and prevent reuse across synchronous or alternative-runtime hosts.
- **Hardcoding domain-specific tool wrappers inside the client:** violates crate boundaries and forces releases whenever a single upstream server adds or renames a tool.
- **Retrying on both `400` and `404`:** risks masking malformed requests or invalid arguments by performing redundant `initialize` handshakes.
- **Collapsing JSON-RPC `error` and `isError: true`:** hides whether a failure happened at the protocol layer (bad method/params/framing) or inside the tool itself (business/domain refusal).

## Consequences

- Every wire rule, SSE edge case, session-expiry transition, and redaction guarantee is testable deterministically using `MockTransport` and `proptest` with zero network access.
- Hosts remain responsible for HTTP client configuration (timeouts, TLS, redirect policy, socket-level body limits), reading token files from disk, and defining typed structs for the specific MCP tools they invoke.
