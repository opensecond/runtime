//! Zero-I/O Streamable HTTP Model Context Protocol (MCP) JSON-RPC 2.0 client primitives.
//!
//! `opensecond-mcp-client` implements the wire framing, secret handling, SSE decoding, tool-result
//! unwrapping, and session lifecycle of a Streamable HTTP MCP client without depending on any
//! async runtime, HTTP library, or application-specific tool schema.
//!
//! # Reading order
//!
//! 1. [`error`] — `#[non_exhaustive]` typed errors separating transport failures, HTTP status
//!    failures, protocol/framing/JSON-RPC errors, token parsing errors, and tool-level
//!    `isError: true` refusals.
//! 2. [`tokens`] — [`BearerToken`] (`Zeroizing<String>` with redacted `Debug`) and
//!    [`parse_token_lines`] / [`TokenMap`] for `NAME=TOKEN` configuration text.
//! 3. [`http`] — pluggable [`McpHttpTransport`] trait, redacted [`HttpRequest`],
//!    [`HttpResponse`] with case-insensitive header lookup, and [`MockTransport`].
//! 4. [`sse`] — pure `text/event-stream` frame parser and JSON-RPC response matcher.
//! 5. [`jsonrpc`] — MCP JSON-RPC 2.0 request/notification/response envelopes and dual JSON/SSE
//!    HTTP response decoding.
//! 6. [`result`] — [`ToolCallResult`] unwrapper respecting `structuredContent`,
//!    `content[].text`, and `isError: true`.
//! 7. [`session`] — [`McpSessionClient`] driving the `initialize` ->
//!    `notifications/initialized` handshake, `Mcp-Session-Id` reuse, and single automatic
//!    re-initialization on HTTP `404`.
//!
//! # Minimal example
//!
//! ```
//! use opensecond_mcp_client::{
//!     BearerToken, ClientInfo, HEADER_CONTENT_TYPE, HEADER_MCP_SESSION_ID, HttpResponse,
//!     MCP_PROTOCOL_VERSION, McpClientConfig, McpSessionClient, MockTransport,
//! };
//! use serde_json::json;
//!
//! let token = BearerToken::new("example-token-123")?;
//! assert!(!format!("{token:?}").contains("example-token-123"));
//!
//! let mock = MockTransport::new()
//!     .with_response(
//!         HttpResponse::new(
//!             200,
//!             json!({
//!                 "jsonrpc": "2.0",
//!                 "id": 1,
//!                 "result": { "protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {} }
//!             })
//!             .to_string(),
//!         )
//!         .with_header(HEADER_CONTENT_TYPE, "application/json")
//!         .with_header(HEADER_MCP_SESSION_ID, "sess-demo"),
//!     )
//!     .with_response(HttpResponse::new(202, ""));
//!
//! let client = McpSessionClient::new(
//!     mock,
//!     McpClientConfig::new("https://example.test/mcp", ClientInfo::new("demo", "0.1.0"))
//!         .with_bearer_token(token),
//! );
//! let _ = client.protocol_version();
//! # Ok::<(), opensecond_mcp_client::TokenParseError>(())
//! ```
//!
//! # What this crate does not do
//!
//! - Opens no sockets, reads no files, spawns no tasks, and reads no ambient clock.
//! - Hardcodes no application-specific or vendor-specific MCP tool names or schemas.
//! - Does not implement server-side MCP handlers, OAuth flows, or persistent session storage.

pub mod error;
pub mod http;
pub mod jsonrpc;
pub mod result;
pub mod session;
pub mod sse;
pub mod tokens;

pub use error::{McpError, ProtocolError, TokenParseError, ToolRefusedError, TransportError};
pub use http::{
    ACCEPT_JSON_OR_SSE, CONTENT_TYPE_JSON, HEADER_ACCEPT, HEADER_AUTHORIZATION,
    HEADER_CONTENT_TYPE, HEADER_MCP_PROTOCOL_VERSION, HEADER_MCP_SESSION_ID, HttpMethod,
    HttpRequest, HttpResponse, McpHttpTransport, MockTransport,
};
pub use jsonrpc::{
    ClientInfo, DEFAULT_MAX_BODY_BYTES, JSONRPC_VERSION, JsonRpcErrorObject, JsonRpcNotification,
    JsonRpcRequest, JsonRpcResponse, MCP_PROTOCOL_VERSION, RequestId, build_initialize_request,
    build_initialized_notification, build_tool_call_request, decode_http_response,
};
pub use result::{
    ContentBlock, ToolCallResult, decode_tool_result, extract_tool_json, extract_tool_text,
    parse_tool_result,
};
pub use session::{McpClientConfig, McpSessionClient};
pub use sse::{
    DEFAULT_MAX_SSE_BYTES, SseEvent, extract_jsonrpc_from_sse, parse_sse_events,
    parse_sse_events_with_limit,
};
pub use tokens::{BearerToken, MAX_TOKEN_BYTES, TokenMap, parse_token_lines};
