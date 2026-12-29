# `opensecond-mcp-client`

Zero-I/O Streamable HTTP Model Context Protocol (MCP) JSON-RPC 2.0 client primitives over a pluggable HTTP transport:

- **Typed error separation** (`error.rs`): `#[non_exhaustive]` errors distinguishing transport failures, HTTP status failures, protocol/framing/JSON-RPC errors, token parsing errors, and tool-level refusals (`isError: true`).
- **Secret-redacted bearer tokens** (`tokens.rs`): `BearerToken` wrapped in `Zeroizing<String>` with redacted `Debug`, plus pure `NAME=TOKEN` text parsing into `TokenMap`.
- **Pluggable HTTP seam** (`http.rs`): async `McpHttpTransport` trait, `HttpRequest` (redacting `Authorization` and `Proxy-Authorization` headers and omitting raw body contents in `Debug`), `HttpResponse` with case-insensitive header lookup, and FIFO `MockTransport` for tests.
- **Pure SSE frame parser** (`sse.rs`): decodes `text/event-stream` with `\r\n`, `\n`, and `\r` line endings, optional UTF-8 BOM, comments, `event:`/`id:`/`retry:` fields, multi-line `data:` concatenation, and matching JSON-RPC response ID extraction.
- **JSON-RPC 2.0 framing & dual decoding** (`jsonrpc.rs`): generic `initialize`, `notifications/initialized`, and `tools/call` builders plus `decode_http_response` handling both `application/json` and `text/event-stream`.
- **Typed tool-result unwrapping** (`result.rs`): `ToolCallResult` and `ContentBlock` preserving unknown block types, preferring `structuredContent` over `content[].text`, and mapping `isError: true` to `McpError::ToolRefused`.
- **Session client** (`session.rs`): `McpSessionClient<T>` managing lazy/eager `initialize` -> `notifications/initialized`, `Mcp-Session-Id` reuse, live token rotation, and a single automatic re-initialize on HTTP `404`.

## Reading order

| Step | File | What it defines |
| --- | --- | --- |
| 1 | [`src/error.rs`](src/error.rs) | `McpError`, `TransportError`, `ProtocolError`, `ToolRefusedError`, `TokenParseError` |
| 2 | [`src/tokens.rs`](src/tokens.rs) | `BearerToken`, `TokenMap`, `parse_token_lines` |
| 3 | [`src/http.rs`](src/http.rs) | `McpHttpTransport`, `HttpRequest`, `HttpResponse`, `MockTransport` |
| 4 | [`src/sse.rs`](src/sse.rs) | `SseEvent`, `parse_sse_events`, `extract_jsonrpc_from_sse` |
| 5 | [`src/jsonrpc.rs`](src/jsonrpc.rs) | `MCP_PROTOCOL_VERSION`, `ClientInfo`, request builders, `decode_http_response` |
| 6 | [`src/result.rs`](src/result.rs) | `ToolCallResult`, `ContentBlock`, `extract_tool_json`, `extract_tool_text`, `decode_tool_result` |
| 7 | [`src/session.rs`](src/session.rs) | `McpClientConfig`, `McpSessionClient` |

Then read [`docs/CONCEPTS.md`](docs/CONCEPTS.md) for protocol rules and guarantees, [`docs/ADR-0001-streamable-mcp-client.md`](docs/ADR-0001-streamable-mcp-client.md) for design trade-offs, and run [`examples/walkthrough.rs`](examples/walkthrough.rs) with `cargo run -p opensecond-mcp-client --example walkthrough`.

## Minimal snippet

```rust
use opensecond_mcp_client::{
    BearerToken, ClientInfo, HEADER_CONTENT_TYPE, HEADER_MCP_SESSION_ID, HttpResponse,
    MCP_PROTOCOL_VERSION, McpClientConfig, McpSessionClient, MockTransport,
};
use serde_json::json;

let token = BearerToken::new("example-token-123")?;
let mock = MockTransport::new()
    .with_response(
        HttpResponse::new(
            200,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": { "protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {} }
            })
            .to_string(),
        )
        .with_header(HEADER_CONTENT_TYPE, "application/json")
        .with_header(HEADER_MCP_SESSION_ID, "sess-demo"),
    )
    .with_response(HttpResponse::new(202, ""));

let client = McpSessionClient::new(
    mock,
    McpClientConfig::new("https://example.test/mcp", ClientInfo::new("demo", "0.1.0"))
        .with_bearer_token(token),
);
let _ = client.protocol_version();
# Ok::<(), opensecond_mcp_client::TokenParseError>(())
```

## What it doesn't do

- **Zero I/O and framework-free.** No `tokio`, `reqwest`, `axum`, filesystem reads, sockets, or ambient clocks.
- **Zero app-specific tool names.** Callers supply any MCP tool name and JSON arguments to `call_tool` / `call_tool_typed`.
- **No OAuth, TLS, or redirect handling.** Implementors of `McpHttpTransport` own timeouts, TLS verification, body-size limits at the socket layer, and disabling cross-origin redirects when sending bearer tokens.
- **No server-side MCP handling or durable session storage.**
