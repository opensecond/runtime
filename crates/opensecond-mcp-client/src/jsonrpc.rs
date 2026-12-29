//! MCP JSON-RPC 2.0 message framing and dual JSON / SSE HTTP response decoding.
//!
//! All builders here are 100% generic: callers supply the MCP tool name and JSON arguments to
//! [`build_tool_call_request`].

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::ProtocolError;
use crate::http::HttpResponse;
use crate::sse::extract_jsonrpc_from_sse;

/// JSON-RPC wire protocol version.
pub const JSONRPC_VERSION: &str = "2.0";

/// Default MCP Streamable HTTP protocol version sent in `MCP-Protocol-Version` and `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";

/// Default maximum HTTP response body size (8 MiB) decoded by [`decode_http_response`].
pub const DEFAULT_MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

/// A JSON-RPC 2.0 request identifier (unsigned integer or string).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RequestId {
    /// Numeric identifier.
    Number(u64),
    /// String identifier.
    String(String),
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number(n) => write!(f, "{n}"),
            Self::String(s) => f.write_str(s),
        }
    }
}

/// Client identification metadata sent in the MCP `initialize` handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientInfo {
    /// Logical client name.
    pub name: String,
    /// Client version string.
    pub version: String,
}

impl ClientInfo {
    /// Creates a new [`ClientInfo`].
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
        }
    }
}

/// A JSON-RPC 2.0 request envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    /// Always `"2.0"`.
    pub jsonrpc: String,
    /// Correlation identifier matched against the response's `id`.
    pub id: RequestId,
    /// RPC method name (for example `"initialize"` or `"tools/call"`).
    pub method: String,
    /// Optional method parameters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

/// A JSON-RPC 2.0 notification envelope (no `id`, no response expected).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcNotification {
    /// Always `"2.0"`.
    pub jsonrpc: String,
    /// Notification method name (for example `"notifications/initialized"`).
    pub method: String,
    /// Optional notification parameters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

/// A JSON-RPC 2.0 error object returned when the protocol call itself failed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcErrorObject {
    /// Optional numeric JSON-RPC error code.
    #[serde(default)]
    pub code: Option<i64>,
    /// Human-readable error message.
    #[serde(default)]
    pub message: String,
    /// Optional structured error payload.
    #[serde(default)]
    pub data: Option<Value>,
}

/// A JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    /// Optional `"2.0"` marker.
    #[serde(default)]
    pub jsonrpc: Option<String>,
    /// Matching request identifier.
    #[serde(default)]
    pub id: Option<RequestId>,
    /// Result value when the call succeeded at the JSON-RPC layer.
    #[serde(default)]
    pub result: Option<Value>,
    /// Error object when the call failed at the JSON-RPC layer.
    #[serde(default)]
    pub error: Option<JsonRpcErrorObject>,
}

impl JsonRpcResponse {
    /// Unwraps the JSON-RPC response into its `result` value, converting a JSON-RPC `error`
    /// object into [`ProtocolError::RpcError`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::RpcError`] when `error` is present, or
    /// [`ProtocolError::MissingResult`] when neither `error` nor `result` is present.
    pub fn into_result(self) -> Result<Value, ProtocolError> {
        if let Some(error) = self.error {
            return Err(ProtocolError::RpcError {
                code: error.code,
                message: if error.message.is_empty() {
                    "JSON-RPC error".to_owned()
                } else {
                    error.message
                },
                data: error.data,
            });
        }
        self.result.ok_or(ProtocolError::MissingResult)
    }
}

/// Builds an MCP `initialize` JSON-RPC 2.0 request.
pub fn build_initialize_request(
    id: RequestId,
    protocol_version: &str,
    client: &ClientInfo,
) -> JsonRpcRequest {
    JsonRpcRequest {
        jsonrpc: JSONRPC_VERSION.to_owned(),
        id,
        method: "initialize".to_owned(),
        params: Some(json!({
            "protocolVersion": protocol_version,
            "capabilities": {},
            "clientInfo": client,
        })),
    }
}

/// Builds an MCP `notifications/initialized` JSON-RPC 2.0 notification.
pub fn build_initialized_notification() -> JsonRpcNotification {
    JsonRpcNotification {
        jsonrpc: JSONRPC_VERSION.to_owned(),
        method: "notifications/initialized".to_owned(),
        params: None,
    }
}

/// Builds a generic MCP `tools/call` JSON-RPC 2.0 request for any `tool_name` and `arguments`.
pub fn build_tool_call_request(
    id: RequestId,
    tool_name: &str,
    arguments: &Value,
) -> JsonRpcRequest {
    JsonRpcRequest {
        jsonrpc: JSONRPC_VERSION.to_owned(),
        id,
        method: "tools/call".to_owned(),
        params: Some(json!({
            "name": tool_name,
            "arguments": arguments,
        })),
    }
}

/// Decodes a JSON-RPC 2.0 response from an [`HttpResponse`] whose body is either
/// `application/json` or `text/event-stream`.
///
/// When `Content-Type` is absent, a body beginning with `{` is decoded as JSON and a body
/// containing `data:` is decoded as an SSE event stream.
///
/// # Errors
///
/// Returns [`ProtocolError::BodyTooLarge`], [`ProtocolError::InvalidUtf8`],
/// [`ProtocolError::InvalidSse`], [`ProtocolError::InvalidJsonRpc`], or
/// [`ProtocolError::MissingResponseId`].
pub fn decode_http_response(
    response: &HttpResponse,
    expected_id: &RequestId,
) -> Result<JsonRpcResponse, ProtocolError> {
    if response.body.len() > DEFAULT_MAX_BODY_BYTES {
        return Err(ProtocolError::BodyTooLarge {
            actual: response.body.len(),
            limit: DEFAULT_MAX_BODY_BYTES,
        });
    }
    let body = response.body_text()?;
    match response.media_type().as_deref() {
        Some("text/event-stream") => extract_jsonrpc_from_sse(body, expected_id),
        Some(media) if media == "application/json" || media.ends_with("+json") => {
            decode_json_body(body, expected_id)
        }
        Some(other) => Err(ProtocolError::InvalidJsonRpc {
            reason: format!("unsupported content type: {other}"),
        }),
        None => {
            if body.trim_start().starts_with('{') {
                decode_json_body(body, expected_id)
            } else if body.contains("data:") {
                extract_jsonrpc_from_sse(body, expected_id)
            } else {
                Err(ProtocolError::InvalidJsonRpc {
                    reason: "missing Content-Type and body is neither JSON object nor SSE stream"
                        .to_owned(),
                })
            }
        }
    }
}

fn decode_json_body(body: &str, expected_id: &RequestId) -> Result<JsonRpcResponse, ProtocolError> {
    let response: JsonRpcResponse =
        serde_json::from_str(body).map_err(|err| ProtocolError::InvalidJsonRpc {
            reason: err.to_string(),
        })?;
    if let Some(version) = response.jsonrpc.as_deref()
        && version != JSONRPC_VERSION
    {
        return Err(ProtocolError::InvalidJsonRpc {
            reason: format!("unsupported jsonrpc version: {version}"),
        });
    }
    if response.id.as_ref() != Some(expected_id) {
        return Err(ProtocolError::MissingResponseId {
            expected: expected_id.clone(),
        });
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::HEADER_CONTENT_TYPE;

    #[test]
    fn builds_initialize_and_tool_call_envelopes() {
        let client = ClientInfo::new("demo-client", "0.1.0");
        let init = build_initialize_request(RequestId::Number(1), MCP_PROTOCOL_VERSION, &client);
        assert_eq!(init.jsonrpc, "2.0");
        assert_eq!(init.method, "initialize");
        assert_eq!(
            init.params.as_ref().and_then(|p| p.get("protocolVersion")),
            Some(&json!(MCP_PROTOCOL_VERSION))
        );

        let ready = build_initialized_notification();
        assert_eq!(ready.method, "notifications/initialized");
        assert!(ready.params.is_none());

        let call = build_tool_call_request(RequestId::Number(2), "echo", &json!({ "msg": "hi" }));
        assert_eq!(call.method, "tools/call");
        assert_eq!(
            call.params,
            Some(json!({ "name": "echo", "arguments": { "msg": "hi" } }))
        );
    }

    #[test]
    fn decodes_json_and_sse_and_checks_ids() {
        let json_resp = HttpResponse::new(
            200,
            r#"{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"ok"}]}}"#,
        )
        .with_header(HEADER_CONTENT_TYPE, "application/json; charset=utf-8");
        let decoded = decode_http_response(&json_resp, &RequestId::Number(3)).unwrap();
        assert!(decoded.into_result().is_ok());

        let wrong_id = decode_http_response(&json_resp, &RequestId::Number(4)).unwrap_err();
        assert!(matches!(wrong_id, ProtocolError::MissingResponseId { .. }));

        let sse_resp = HttpResponse::new(
            200,
            "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":\"abc\",\"result\":{\"ok\":true}}\n\n",
        )
        .with_header(HEADER_CONTENT_TYPE, "text/event-stream");
        let decoded =
            decode_http_response(&sse_resp, &RequestId::String("abc".to_owned())).unwrap();
        assert_eq!(decoded.into_result().unwrap(), json!({ "ok": true }));
    }

    #[test]
    fn rejects_unsupported_content_type_and_bad_version() {
        let html = HttpResponse::new(200, "<html>error</html>")
            .with_header(HEADER_CONTENT_TYPE, "text/html");
        assert!(matches!(
            decode_http_response(&html, &RequestId::Number(1)),
            Err(ProtocolError::InvalidJsonRpc { .. })
        ));

        let bad_ver = HttpResponse::new(200, r#"{"jsonrpc":"1.0","id":1,"result":{}}"#)
            .with_header(HEADER_CONTENT_TYPE, "application/json");
        assert!(matches!(
            decode_http_response(&bad_ver, &RequestId::Number(1)),
            Err(ProtocolError::InvalidJsonRpc { .. })
        ));
    }

    #[test]
    fn maps_rpc_error_object_to_protocol_rpc_error() {
        let rpc_err = HttpResponse::new(
            200,
            r#"{"jsonrpc":"2.0","id":5,"error":{"code":-32601,"message":"Method not found"}}"#,
        )
        .with_header(HEADER_CONTENT_TYPE, "application/json");
        let err = decode_http_response(&rpc_err, &RequestId::Number(5))
            .unwrap()
            .into_result()
            .unwrap_err();
        assert!(matches!(
            err,
            ProtocolError::RpcError {
                code: Some(-32601),
                ..
            }
        ));
    }
}
