//! Golden integration tests covering JSON-RPC framing, SSE streams, session expiry recovery,
//! `isError` tool refusals, JSON-RPC errors, and transport failures.

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use opensecond_mcp_client::{
    ACCEPT_JSON_OR_SSE, BearerToken, ClientInfo, HEADER_ACCEPT, HEADER_AUTHORIZATION,
    HEADER_CONTENT_TYPE, HEADER_MCP_PROTOCOL_VERSION, HEADER_MCP_SESSION_ID, HttpResponse,
    MCP_PROTOCOL_VERSION, McpClientConfig, McpError, McpSessionClient, MockTransport,
    ProtocolError, RequestId, TransportError, decode_http_response, parse_token_lines,
};
use serde::Deserialize;
use serde_json::json;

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

fn init_response(id: u64, session_id: &str) -> HttpResponse {
    HttpResponse::new(
        200,
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "golden-server", "version": "1.0.0" }
            }
        })
        .to_string(),
    )
    .with_header(HEADER_CONTENT_TYPE, "application/json")
    .with_header(HEADER_MCP_SESSION_ID, session_id)
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct WeatherReport {
    city: String,
    temp_c: i32,
}

fn golden_roundtrip_mock() -> MockTransport {
    let mock = MockTransport::new();
    // 1. initialize (returned over SSE to verify dual-mode init decoding)
    mock.push_response(
        HttpResponse::new(
            200,
            format!(
                ": opening\r\n\
                 event: message\r\n\
                 id: evt-1\r\n\
                 data: {}\r\n\r\n",
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": { "protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {} }
                })
            ),
        )
        .with_header(HEADER_CONTENT_TYPE, "text/event-stream; charset=utf-8")
        .with_header("mcp-session-id", "sess-golden-01"),
    );
    // 2. notifications/initialized
    mock.push_response(HttpResponse::new(202, ""));
    // 3. JSON tool call response using content[].text
    mock.push_response(
        HttpResponse::new(
            200,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "result": {
                    "content": [{
                        "type": "text",
                        "text": "{\"city\":\"Lisbon\",\"temp_c\":22}"
                    }]
                }
            })
            .to_string(),
        )
        .with_header(HEADER_CONTENT_TYPE, "application/json"),
    );
    // 4. SSE tool call response with preceding progress notification and structuredContent
    mock.push_response(
        HttpResponse::new(
            200,
            format!(
                "event: message\n\
                 data: {}\n\n\
                 event: message\n\
                 data: {}\n\n",
                json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/message",
                    "params": { "level": "info", "data": "fetching" }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "result": {
                        "structuredContent": { "city": "Oslo", "temp_c": 4 }
                    }
                })
            ),
        )
        .with_header(HEADER_CONTENT_TYPE, "text/event-stream"),
    );
    mock
}

#[test]
fn golden_handshake_headers_json_and_sse_roundtrip() {
    let tokens = parse_token_lines(
        "# environment endpoints\n\
         primary = tok_live_abc==\n\
         secondary = tok_backup_xyz\n",
    )
    .unwrap();
    let token: BearerToken = tokens.lookup("primary").unwrap().clone();

    let client = McpSessionClient::new(
        golden_roundtrip_mock(),
        McpClientConfig::new(
            "https://example.test/mcp",
            ClientInfo::new("golden", "1.0.0"),
        )
        .with_bearer_token(token),
    );

    let first: WeatherReport =
        block_on(client.call_tool_typed("lookup_weather", json!({ "city": "Lisbon" }))).unwrap();
    assert_eq!(
        first,
        WeatherReport {
            city: "Lisbon".to_owned(),
            temp_c: 22
        }
    );

    let second: WeatherReport =
        block_on(client.call_tool_typed("lookup_weather", json!({ "city": "Oslo" }))).unwrap();
    assert_eq!(
        second,
        WeatherReport {
            city: "Oslo".to_owned(),
            temp_c: 4
        }
    );

    let requests = client.transport().requests();
    assert_eq!(requests.len(), 4);
    for (idx, req) in requests.iter().enumerate() {
        assert_eq!(req.header(HEADER_ACCEPT), Some(ACCEPT_JSON_OR_SSE));
        assert_eq!(
            req.header(HEADER_MCP_PROTOCOL_VERSION),
            Some(MCP_PROTOCOL_VERSION)
        );
        assert_eq!(
            req.header(HEADER_AUTHORIZATION),
            Some("Bearer tok_live_abc==")
        );
        assert!(!format!("{req:?}").contains("tok_live_abc=="));
        if idx == 0 {
            assert!(req.header(HEADER_MCP_SESSION_ID).is_none());
        } else {
            assert_eq!(req.header(HEADER_MCP_SESSION_ID), Some("sess-golden-01"));
        }
    }
}

#[test]
fn golden_session_expiry_reinitializes_once_and_preserves_error_kinds() {
    let mock = MockTransport::new();
    mock.push_response(init_response(1, "sess-old"));
    mock.push_response(HttpResponse::new(202, ""));
    // Expired session -> 404
    mock.push_response(HttpResponse::new(404, "Session not found"));
    // Re-init
    mock.push_response(init_response(3, "sess-new"));
    mock.push_response(HttpResponse::new(202, ""));
    // Tool refusal (isError: true)
    mock.push_response(
        HttpResponse::new(
            200,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "result": {
                    "isError": true,
                    "content": [{
                        "type": "text",
                        "text": "{\"code\":\"quota_exceeded\",\"message\":\"Daily limit reached\"}"
                    }]
                }
            })
            .to_string(),
        )
        .with_header(HEADER_CONTENT_TYPE, "application/json"),
    );
    // JSON-RPC protocol error
    mock.push_response(
        HttpResponse::new(
            200,
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "error": { "code": -32602, "message": "Invalid params" }
            })
            .to_string(),
        )
        .with_header(HEADER_CONTENT_TYPE, "application/json"),
    );
    // Transport error
    mock.push_error(TransportError::new("connection reset by peer"));

    let client = McpSessionClient::new(
        mock,
        McpClientConfig::new(
            "https://example.test/mcp",
            ClientInfo::new("golden", "1.0.0"),
        ),
    );

    let refused =
        block_on(client.call_tool_typed::<WeatherReport>("lookup_weather", json!({}))).unwrap_err();
    match refused {
        McpError::ToolRefused(err) => {
            assert_eq!(err.code.as_deref(), Some("quota_exceeded"));
            assert_eq!(err.message, "Daily limit reached");
        }
        other => panic!("expected ToolRefused, got {other:?}"),
    }
    assert_eq!(client.session_id().as_deref(), Some("sess-new"));

    let rpc_err = block_on(client.call_tool("lookup_weather", json!({}))).unwrap_err();
    assert!(matches!(
        rpc_err,
        McpError::Protocol(ProtocolError::RpcError {
            code: Some(-32602),
            ..
        })
    ));

    let transport_err = block_on(client.call_tool("lookup_weather", json!({}))).unwrap_err();
    assert!(matches!(transport_err, McpError::Transport(_)));
}

#[test]
fn golden_initialize_without_session_header_fails() {
    let mock = MockTransport::new().with_response(
        HttpResponse::new(
            200,
            json!({ "jsonrpc": "2.0", "id": 1, "result": {} }).to_string(),
        )
        .with_header(HEADER_CONTENT_TYPE, "application/json"),
    );
    let client = McpSessionClient::new(
        mock,
        McpClientConfig::new(
            "https://example.test/mcp",
            ClientInfo::new("golden", "1.0.0"),
        ),
    );
    let err = block_on(client.initialize()).unwrap_err();
    assert!(matches!(
        err,
        McpError::Protocol(ProtocolError::MissingSessionId)
    ));
    assert_eq!(client.session_id(), None);
}

#[test]
fn golden_sniffing_without_content_type_header() {
    let json_body = HttpResponse::new(200, r#"{"jsonrpc":"2.0","id":9,"result":{"ok":true}}"#);
    assert_eq!(
        decode_http_response(&json_body, &RequestId::Number(9))
            .unwrap()
            .into_result()
            .unwrap(),
        json!({ "ok": true })
    );

    let sse_body = HttpResponse::new(
        200,
        "data: {\"jsonrpc\":\"2.0\",\"id\":10,\ndata: \"result\":{\"ok\":true}}\n",
    );
    assert_eq!(
        decode_http_response(&sse_body, &RequestId::Number(10))
            .unwrap()
            .into_result()
            .unwrap(),
        json!({ "ok": true })
    );
}
