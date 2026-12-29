//! End-to-end walkthrough of `opensecond-mcp-client` using [`MockTransport`].

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use opensecond_mcp_client::{
    ClientInfo, HEADER_CONTENT_TYPE, HEADER_MCP_SESSION_ID, HttpResponse, MCP_PROTOCOL_VERSION,
    McpClientConfig, McpError, McpSessionClient, MockTransport, parse_token_lines,
};
use serde::Deserialize;
use serde_json::json;

type WalkResult<T> = Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, Deserialize)]
struct AddOutput {
    sum: i64,
}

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

fn init_reply(id: u64, session_id: &str) -> HttpResponse {
    HttpResponse::new(
        200,
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": { "tools": {} }
            }
        })
        .to_string(),
    )
    .with_header(HEADER_CONTENT_TYPE, "application/json")
    .with_header(HEADER_MCP_SESSION_ID, session_id)
}

fn main() -> WalkResult<()> {
    println!("=== 1. Token Parsing & Redaction ===");
    let raw_tokens = "\
        # MCP endpoint bearer tokens\n\
        demo-node = tok_example_9999==\n\
        backup-node = tok_backup_1234\n";
    let tokens = parse_token_lines(raw_tokens)?;
    let token = tokens
        .lookup("demo-node")
        .cloned()
        .ok_or("missing demo-node token")?;
    println!("Loaded TokenMap (redacted): {tokens:?}");
    println!("Selected BearerToken (redacted): {token:?}");

    let client = McpSessionClient::new(
        scripted_mock(),
        McpClientConfig::new(
            "https://example.test/mcp",
            ClientInfo::new("walkthrough-client", "0.1.0"),
        )
        .with_bearer_token(token),
    );

    println!("\n=== 2. Initialize Handshake & Mcp-Session-Id ===");
    let session_id = block_on(client.initialize())?;
    println!("Negotiated Mcp-Session-Id: {session_id}");

    println!("\n=== 3. JSON Tool Call ===");
    let first: AddOutput = block_on(client.call_tool_typed("math_add", json!({ "a": 3, "b": 4 })))?;
    println!("math_add(3, 4) -> {}", first.sum);

    println!("\n=== 4. SSE Event-Stream Tool Call ===");
    let second: AddOutput =
        block_on(client.call_tool_typed("math_add", json!({ "a": 40, "b": 2 })))?;
    println!("math_add(40, 2) -> {}", second.sum);

    println!("\n=== 5. Expired Session (404) Re-Initialize ===");
    let third: AddOutput =
        block_on(client.call_tool_typed("math_add", json!({ "a": 90, "b": 9 })))?;
    println!(
        "math_add(90, 9) -> {} (new Mcp-Session-Id: {:?})",
        third.sum,
        client.session_id()
    );

    println!("\n=== 6. Tool Refusal (isError: true) ===");
    match block_on(client.call_tool_typed::<AddOutput>("math_add", json!({ "a": 999_999, "b": 1 })))
    {
        Err(McpError::ToolRefused(refused)) => println!("Tool refused cleanly: {refused}"),
        other => return Err(format!("expected ToolRefused, got {other:?}").into()),
    }

    println!("\n=== 7. Redacted Request Inspection ===");
    println!(
        "Total HTTP requests sent: {}",
        client.transport().request_count()
    );
    if let Some(first_req) = client.transport().requests().first() {
        println!("First request Debug: {first_req:?}");
    }
    Ok(())
}

fn scripted_mock() -> MockTransport {
    let mock = MockTransport::new();
    // Initial handshake (initialize + notifications/initialized)
    mock.push_response(init_reply(1, "sess-alpha"));
    mock.push_response(HttpResponse::new(202, ""));
    // JSON tool call response
    mock.push_response(
        HttpResponse::new(
            200,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "result": {
                    "content": [{ "type": "text", "text": "{\"sum\": 7}" }]
                }
            })
            .to_string(),
        )
        .with_header(HEADER_CONTENT_TYPE, "application/json"),
    );
    // SSE event-stream tool call response
    mock.push_response(
        HttpResponse::new(
            200,
            format!(
                ": heartbeat\r\n\
                 event: message\r\n\
                 data: {}\r\n\r\n\
                 event: message\r\n\
                 data: {}\r\n\r\n",
                json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": { "progress": 100 }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "result": { "structuredContent": { "sum": 42 } }
                })
            ),
        )
        .with_header(HEADER_CONTENT_TYPE, "text/event-stream"),
    );
    // Expired session -> 404 -> single re-initialize -> retry succeeds
    mock.push_response(HttpResponse::new(404, "Session expired"));
    mock.push_response(init_reply(5, "sess-beta"));
    mock.push_response(HttpResponse::new(202, ""));
    mock.push_response(
        HttpResponse::new(
            200,
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "result": { "structuredContent": { "sum": 99 } }
            })
            .to_string(),
        )
        .with_header(HEADER_CONTENT_TYPE, "application/json"),
    );
    // Tool refusal (isError: true)
    mock.push_response(
        HttpResponse::new(
            200,
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "result": {
                    "isError": true,
                    "content": [{
                        "type": "text",
                        "text": "{\"code\":\"overflow\",\"message\":\"Argument out of range\"}"
                    }]
                }
            })
            .to_string(),
        )
        .with_header(HEADER_CONTENT_TYPE, "application/json"),
    );

    mock
}
