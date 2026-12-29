# Concepts & Guarantees

`opensecond-mcp-client` isolates the framing, secret handling, response decoding, and session rules of a Streamable HTTP MCP client from HTTP libraries, async runtimes, and application-specific tool schemas.

## 1. Streamable HTTP MCP Lifecycle

Every outgoing message is an HTTP `POST` carrying:

- `Content-Type: application/json`
- `Accept: application/json, text/event-stream`
- `MCP-Protocol-Version: <version>` (defaults to `2025-06-18`)
- `Authorization: Bearer <token>` when a `BearerToken` is configured
- `Mcp-Session-Id: <id>` on every request after `initialize`

The handshake runs lazily on the first tool call (or eagerly via `McpSessionClient::initialize`):

1. Send `initialize` without `Mcp-Session-Id`.
2. Require a 2xx response **and** a non-empty `Mcp-Session-Id` header **and** a valid JSON-RPC `result` matching the request ID.
3. Send `notifications/initialized` with `Mcp-Session-Id` and require a 2xx response (`202 Accepted` or `200 OK`).
4. Cache `Mcp-Session-Id` for subsequent `tools/call` requests.

If `initialize` fails at any step, no session ID is cached.

## 2. JSON vs SSE Response Rules

Streamable HTTP MCP servers may reply to any `POST` request with either `application/json` (or `*+json`) or `text/event-stream`:

- **`application/json`:** parsed as a single JSON-RPC 2.0 object. Its `jsonrpc` field (if present) must equal `"2.0"` and its `id` must match the sent `RequestId`.
- **`text/event-stream`:** parsed by `sse::parse_sse_events`:
  - Supports `\r\n`, `\n`, and standalone `\r` line endings, plus an optional leading UTF-8 BOM.
  - Ignores comment lines starting with `:`.
  - Strips at most one leading space after `:` on field lines.
  - Concatenates multi-line `data:` fields with `\n`.
  - Ignores `id:` values containing `\0` and non-digit `retry:` values.
  - Dispatches buffered `data:` at EOF if a server closes a single-response stream without a trailing blank line.
  - `extract_jsonrpc_from_sse` skips events whose `event:` type is set to anything other than `"message"`, skips JSON-RPC notifications (missing `id` or containing `method`), skips responses for other IDs, and returns the first response matching `expected_id`.
- **Missing `Content-Type`:** bodies starting with `{` (ignoring leading whitespace) are decoded as JSON; bodies containing `data:` are decoded as SSE; anything else fails with `ProtocolError::InvalidJsonRpc`.
- **Other `Content-Type` (e.g., `text/html`):** rejected with `ProtocolError::InvalidJsonRpc`.

## 3. Session Expiry & Single Re-Initialization

When a `tools/call` request receives HTTP `404`:

1. The cached `Mcp-Session-Id` is cleared **only if it still matches the session ID sent** (so a concurrent caller that already opened a fresh session is not clobbered).
2. On the first `404`, `McpSessionClient` runs one fresh `initialize` -> `notifications/initialized` handshake and retries the tool call once.
3. If the retried call also returns `404`, the stale session is cleared and `McpError::HttpStatus { status: 404, .. }` is returned. The client never loops.

HTTP `400` is **not** automatically retried, because it can signal genuinely invalid request framing or arguments rather than an expired session.

## 4. `isError` vs JSON-RPC Error vs Transport Error vs HTTP Status

The crate separates four distinct failure layers so callers can apply the right retry, UX, and alerting policy:

| Failure layer | Error variant | Meaning |
| --- | --- | --- |
| Network / socket / client | `McpError::Transport(TransportError)` | Transport failed before returning an HTTP response (DNS, TLS, timeout, reset). |
| HTTP layer | `McpError::HttpStatus { status, body }` | Server returned a non-2xx HTTP status (body snippet capped at 512 bytes). |
| Protocol / RPC layer | `McpError::Protocol(ProtocolError)` | Invalid SSE/JSON-RPC framing, missing `Mcp-Session-Id`, mismatched ID, JSON-RPC `error` object (`RpcError`), or schema mismatch (`InvalidToolResult`). |
| Application / tool layer | `McpError::ToolRefused(ToolRefusedError)` | Tool ran and returned `isError: true` with optional `{ code, message }` extracted from `structuredContent` or text content. |

`McpSessionClient::call_tool` returns `Ok(ToolCallResult)` so callers that want to inspect raw non-JSON content blocks or `isError` flags can do so. `call_tool_typed` (and `extract_tool_json` / `decode_tool_result`) checks `is_error` first and converts it into `McpError::ToolRefused`.

## 5. Token Redaction Guarantees

- `BearerToken` stores its value in `zeroize::Zeroizing<String>` so heap bytes are wiped on drop.
- `BearerToken::new` and `parse_token_lines` accept only 1..=4096 visible ASCII bytes (`0x21..=0x7E`), preventing HTTP header injection via CR/LF or whitespace while allowing `=` (e.g., base64 padding).
- `BearerToken::Debug` always formats as `BearerToken(<redacted>)`.
- `TokenMap::Debug` prints logical entry names with redacted values.
- `HttpRequest::Debug` redacts `Authorization` and `Proxy-Authorization` values (case-insensitive) and prints `body_bytes` instead of raw body contents.
- If a `NAME` appears multiple times in `parse_token_lines`, the later entry overwrites the earlier one.

## Limits & Where Guarantees Stop Holding

- **Default body/SSE ceiling:** `DEFAULT_MAX_BODY_BYTES` and `DEFAULT_MAX_SSE_BYTES` are both 8 MiB. Transports must still cap bytes while reading from the socket so an unbounded response cannot exhaust memory before reaching this crate.
- **No `Copy` wiping outside `BearerToken`:** once a caller calls `BearerToken::expose()` or copies the token into an `HttpRequest` header vector, that copy lives in a plain `String` until the transport drops it.
- **Redirects and TLS:** `McpHttpTransport` implementors must disable cross-origin redirects when `Authorization` is present and verify TLS certificates.
- **Streaming notifications:** this crate models single request/response interactions over `POST` and does not maintain a background `GET` SSE subscription loop.
