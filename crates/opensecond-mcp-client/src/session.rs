//! Session-managing Streamable HTTP MCP client over a pluggable [`McpHttpTransport`].
//!
//! Performs the `initialize` -> `notifications/initialized` handshake lazily on the first tool
//! call (or eagerly via [`McpSessionClient::initialize`]), persists the negotiated
//! `Mcp-Session-Id`, attaches `MCP-Protocol-Version` and `Accept` on every request, and
//! re-initializes **once** on HTTP `404` when the server reports an expired or unknown session.

use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::{McpError, ProtocolError};
use crate::http::{
    ACCEPT_JSON_OR_SSE, HEADER_ACCEPT, HEADER_MCP_PROTOCOL_VERSION, HEADER_MCP_SESSION_ID,
    HttpRequest, McpHttpTransport,
};
use crate::jsonrpc::{
    ClientInfo, MCP_PROTOCOL_VERSION, RequestId, build_initialize_request,
    build_initialized_notification, build_tool_call_request, decode_http_response,
};
use crate::result::{ToolCallResult, decode_tool_result, parse_tool_result};
use crate::tokens::BearerToken;

/// Configuration for [`McpSessionClient`].
#[derive(Debug, Clone)]
pub struct McpClientConfig {
    /// Absolute HTTP(S) URL of the MCP Streamable HTTP endpoint.
    pub endpoint_url: String,
    /// Client name and version sent in `initialize`.
    pub client_info: ClientInfo,
    /// Protocol version sent in `initialize` and `MCP-Protocol-Version`.
    pub protocol_version: String,
    /// Optional bearer token sent in `Authorization: Bearer <token>`.
    pub bearer_token: Option<BearerToken>,
}

impl McpClientConfig {
    /// Creates a configuration targeting `endpoint_url` using [`MCP_PROTOCOL_VERSION`].
    pub fn new(endpoint_url: impl Into<String>, client_info: ClientInfo) -> Self {
        Self {
            endpoint_url: endpoint_url.into(),
            client_info,
            protocol_version: MCP_PROTOCOL_VERSION.to_owned(),
            bearer_token: None,
        }
    }

    /// Sets the bearer token attached to outgoing requests.
    #[must_use]
    pub fn with_bearer_token(mut self, token: BearerToken) -> Self {
        self.bearer_token = Some(token);
        self
    }

    /// Overrides the MCP protocol version string.
    #[must_use]
    pub fn with_protocol_version(mut self, protocol_version: impl Into<String>) -> Self {
        self.protocol_version = protocol_version.into();
        self
    }
}

#[derive(Debug)]
struct SessionState {
    session_id: Option<String>,
    bearer_token: Option<BearerToken>,
    next_id: u64,
}

/// Zero-I/O Streamable HTTP MCP client generic over any [`McpHttpTransport`].
#[derive(Debug)]
pub struct McpSessionClient<T> {
    transport: T,
    endpoint_url: String,
    client_info: ClientInfo,
    protocol_version: String,
    state: Mutex<SessionState>,
}

impl<T: McpHttpTransport> McpSessionClient<T> {
    /// Constructs a new client with no open session.
    pub fn new(transport: T, config: McpClientConfig) -> Self {
        Self {
            transport,
            endpoint_url: config.endpoint_url,
            client_info: config.client_info,
            protocol_version: config.protocol_version,
            state: Mutex::new(SessionState {
                session_id: None,
                bearer_token: config.bearer_token,
                next_id: 1,
            }),
        }
    }

    /// Returns the currently cached `Mcp-Session-Id`, if any.
    pub fn session_id(&self) -> Option<String> {
        lock(&self.state).session_id.clone()
    }

    /// Drops the cached `Mcp-Session-Id` so the next call runs a fresh handshake.
    pub fn clear_session(&self) {
        lock(&self.state).session_id = None;
    }

    /// Replaces or removes the bearer token used on subsequent requests without recreating the
    /// client (supporting credential rotation).
    pub fn set_bearer_token(&self, token: Option<BearerToken>) {
        lock(&self.state).bearer_token = token;
    }

    /// Returns the configured MCP protocol version string.
    pub fn protocol_version(&self) -> &str {
        &self.protocol_version
    }

    /// Borrows the underlying transport.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Executes the MCP `initialize` -> `notifications/initialized` handshake and caches the
    /// returned `Mcp-Session-Id`.
    ///
    /// # Errors
    ///
    /// Returns [`McpError::Transport`], [`McpError::HttpStatus`], or [`McpError::Protocol`]
    /// (including [`ProtocolError::MissingSessionId`] when the server succeeds without returning
    /// a non-empty `Mcp-Session-Id` header).
    pub async fn initialize(&self) -> Result<String, McpError> {
        let id = self.next_request_id();
        let init = build_initialize_request(id.clone(), &self.protocol_version, &self.client_info);
        let init_body =
            serde_json::to_string(&init).map_err(|err| ProtocolError::InvalidJsonRpc {
                reason: err.to_string(),
            })?;
        let request = self.build_post(init_body, None);
        let response = self.transport.send(request).await?;
        if !response.is_success() {
            return Err(McpError::http_status(response.status, &response.body));
        }

        let session_id = response
            .header(HEADER_MCP_SESSION_ID)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .ok_or(ProtocolError::MissingSessionId)?;

        // Validate the initialize JSON-RPC envelope (JSON or SSE) before caching the session.
        let _ = decode_http_response(&response, &id)?.into_result()?;

        let ready = build_initialized_notification();
        let ready_body =
            serde_json::to_string(&ready).map_err(|err| ProtocolError::InvalidJsonRpc {
                reason: err.to_string(),
            })?;
        let ready_request = self.build_post(ready_body, Some(&session_id));
        let ready_response = self.transport.send(ready_request).await?;
        if !ready_response.is_success() {
            return Err(McpError::http_status(
                ready_response.status,
                &ready_response.body,
            ));
        }

        lock(&self.state).session_id = Some(session_id.clone());
        Ok(session_id)
    }

    /// Calls any MCP tool by name with JSON `arguments`, returning the decoded [`ToolCallResult`]
    /// envelope.
    ///
    /// Lazily calls [`initialize`](Self::initialize) if no session is cached. If the server
    /// replies with HTTP `404` (session expired or unknown), the client clears the stale session
    /// ID, runs a single fresh handshake, and retries the call once.
    ///
    /// # Errors
    ///
    /// Returns [`McpError::Transport`], [`McpError::HttpStatus`], or [`McpError::Protocol`].
    /// Tool-level `isError: true` responses are returned inside `Ok(ToolCallResult)` so callers
    /// can inspect raw content blocks; use [`call_tool_typed`](Self::call_tool_typed) or
    /// [`extract_tool_json`](crate::result::extract_tool_json) to map `isError: true` to
    /// [`McpError::ToolRefused`].
    pub async fn call_tool(
        &self,
        name: &str,
        arguments: Value,
    ) -> Result<ToolCallResult, McpError> {
        let mut retried = false;
        loop {
            let session_id = match self.session_id() {
                Some(session) => session,
                None => self.initialize().await?,
            };
            let id = self.next_request_id();
            let call = build_tool_call_request(id.clone(), name, &arguments);
            let body =
                serde_json::to_string(&call).map_err(|err| ProtocolError::InvalidJsonRpc {
                    reason: err.to_string(),
                })?;
            let request = self.build_post(body, Some(&session_id));
            let response = self.transport.send(request).await?;

            if response.status == 404 && !retried {
                self.clear_session_if_matches(&session_id);
                retried = true;
                continue;
            }
            if !response.is_success() {
                if response.status == 404 {
                    self.clear_session_if_matches(&session_id);
                }
                return Err(McpError::http_status(response.status, &response.body));
            }

            let rpc_result = decode_http_response(&response, &id)?.into_result()?;
            return Ok(parse_tool_result(rpc_result)?);
        }
    }

    /// Calls any MCP tool and decodes its JSON result into `R`, converting `isError: true` into
    /// [`McpError::ToolRefused`].
    ///
    /// # Errors
    ///
    /// Returns any error from [`call_tool`](Self::call_tool), [`McpError::ToolRefused`], or
    /// [`McpError::Protocol`] with [`ProtocolError::InvalidToolResult`].
    pub async fn call_tool_typed<R: DeserializeOwned>(
        &self,
        name: &str,
        arguments: Value,
    ) -> Result<R, McpError> {
        let result = self.call_tool(name, arguments).await?;
        decode_tool_result(&result)
    }

    fn next_request_id(&self) -> RequestId {
        let mut state = lock(&self.state);
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1).max(1);
        RequestId::Number(id)
    }

    fn clear_session_if_matches(&self, expired: &str) {
        let mut state = lock(&self.state);
        if state.session_id.as_deref() == Some(expired) {
            state.session_id = None;
        }
    }

    fn build_post(&self, body: String, session_id: Option<&str>) -> HttpRequest {
        let mut request = HttpRequest::post_json(self.endpoint_url.clone(), body)
            .with_header(HEADER_ACCEPT, ACCEPT_JSON_OR_SSE)
            .with_header(HEADER_MCP_PROTOCOL_VERSION, self.protocol_version.clone());
        if let Some(session_id) = session_id {
            request = request.with_header(HEADER_MCP_SESSION_ID, session_id.to_owned());
        }
        if let Some(token) = lock(&self.state).bearer_token.as_ref() {
            request = request.with_bearer(token);
        }
        request
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::sync::Arc;
    use std::task::{Context, Poll, Wake, Waker};
    use std::thread::{self, Thread};

    use serde::Deserialize;
    use serde_json::json;

    use super::*;
    use crate::http::{HEADER_CONTENT_TYPE, HttpResponse, MockTransport};

    fn block_on<F: Future>(future: F) -> F::Output {
        struct Unpark(Thread);
        impl Wake for Unpark {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
        }
        let waker = Waker::from(Arc::new(Unpark(thread::current())));
        let mut context = Context::from_waker(&waker);
        let mut future = pin!(future);
        loop {
            match future.as_mut().poll(&mut context) {
                Poll::Ready(output) => return output,
                Poll::Pending => thread::park(),
            }
        }
    }

    fn init_ok(id: u64, session: &str) -> HttpResponse {
        HttpResponse::new(
            200,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {} }
            })
            .to_string(),
        )
        .with_header(HEADER_CONTENT_TYPE, "application/json")
        .with_header(HEADER_MCP_SESSION_ID, session)
    }

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct Echo {
        message: String,
    }

    #[test]
    fn performs_handshake_and_reuses_session_and_reinitializes_once_on_404() {
        let mock = MockTransport::new();
        mock.push_response(init_ok(1, "sess-1"));
        mock.push_response(HttpResponse::new(202, ""));
        mock.push_response(
            HttpResponse::new(
                200,
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "result": {
                        "content": [{ "type": "text", "text": "{\"message\":\"first\"}" }]
                    }
                })
                .to_string(),
            )
            .with_header(HEADER_CONTENT_TYPE, "application/json"),
        );
        // Simulate server restart dropping sess-1:
        mock.push_response(HttpResponse::new(404, "session expired"));
        mock.push_response(init_ok(4, "sess-2"));
        mock.push_response(HttpResponse::new(202, ""));
        mock.push_response(
            HttpResponse::new(
                200,
                format!(
                    "event: message\ndata: {}\n\n",
                    json!({
                        "jsonrpc": "2.0",
                        "id": 5,
                        "result": { "structuredContent": { "message": "second" } }
                    })
                ),
            )
            .with_header(HEADER_CONTENT_TYPE, "text/event-stream"),
        );

        let token = BearerToken::new("tok-secret").unwrap();
        let client = McpSessionClient::new(
            mock,
            McpClientConfig::new("https://example.test/mcp", ClientInfo::new("test", "0.1.0"))
                .with_bearer_token(token),
        );

        let first: Echo =
            block_on(client.call_tool_typed("echo", json!({ "message": "first" }))).unwrap();
        assert_eq!(first.message, "first");
        assert_eq!(client.session_id().as_deref(), Some("sess-1"));

        let second: Echo =
            block_on(client.call_tool_typed("echo", json!({ "message": "second" }))).unwrap();
        assert_eq!(second.message, "second");
        assert_eq!(client.session_id().as_deref(), Some("sess-2"));

        let reqs = client.transport().requests();
        assert_eq!(reqs.len(), 7);
        assert!(reqs[0].header(HEADER_MCP_SESSION_ID).is_none());
        assert_eq!(reqs[1].header(HEADER_MCP_SESSION_ID), Some("sess-1"));
        assert_eq!(reqs[2].header(HEADER_MCP_SESSION_ID), Some("sess-1"));
        assert_eq!(reqs[3].header(HEADER_MCP_SESSION_ID), Some("sess-1"));
        assert!(reqs[4].header(HEADER_MCP_SESSION_ID).is_none());
        assert_eq!(reqs[5].header(HEADER_MCP_SESSION_ID), Some("sess-2"));
        assert_eq!(reqs[6].header(HEADER_MCP_SESSION_ID), Some("sess-2"));
    }

    #[test]
    fn stops_after_single_reinitialize_on_repeated_404() {
        let mock = MockTransport::new();
        mock.push_response(init_ok(1, "sess-1"));
        mock.push_response(HttpResponse::new(202, ""));
        mock.push_response(HttpResponse::new(404, "gone"));
        mock.push_response(init_ok(3, "sess-2"));
        mock.push_response(HttpResponse::new(202, ""));
        mock.push_response(HttpResponse::new(404, "still gone"));

        let client = McpSessionClient::new(
            mock,
            McpClientConfig::new("https://example.test/mcp", ClientInfo::new("test", "0.1.0")),
        );

        let err = block_on(client.call_tool("echo", json!({}))).unwrap_err();
        assert!(matches!(err, McpError::HttpStatus { status: 404, .. }));
        assert_eq!(client.session_id(), None);
        assert_eq!(client.transport().request_count(), 6);
    }
}
