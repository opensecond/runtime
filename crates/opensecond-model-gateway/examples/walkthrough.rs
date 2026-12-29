//! End-to-end zero-I/O walkthrough of `opensecond-model-gateway`.

use opensecond_model_gateway::{
    BridgeEndpoint, BridgeToken, Dialect, MessagesRequest, Method, MockTransport, ProbeTarget,
    ProviderKind, ProviderRequest, StreamTranslator, ToolNames, block_on, build_provider_env,
    encode_image_data_url, probe_provider, translate_request, validate_for_save,
};
use serde_json::json;

type WalkResult<T> = Result<T, Box<dyn std::error::Error>>;

fn main() -> WalkResult<()> {
    let config = demo_validation_and_env()?;
    demo_probe(&config);
    demo_translation_and_stream()
}

fn demo_validation_and_env() -> WalkResult<opensecond_model_gateway::ValidatedProviderConfig> {
    println!("=== 1. Provider Validation & Secret Fingerprinting ===");
    let req = ProviderRequest {
        provider: ProviderKind::OpenAi.as_str().to_owned(),
        api_key: Some("sk-proj-example-key-987654".to_owned()),
        base_url: None,
        model: Some("gpt-5".to_owned()),
        fast_model: Some("gpt-5-mini".to_owned()),
        binary_path: None,
        config_dir: None,
    };
    println!("Redacted request debug: {req:?}");
    let config = validate_for_save(&req)?;
    if let Some(key) = &config.api_key {
        println!(
            "Key debug: {key:?}, hint: {}, fingerprint: {}",
            key.hint(),
            key.fingerprint()
        );
    }

    println!("\n=== 2. Declarative Environment Synthesis ===");
    let bridge = BridgeEndpoint::new(
        "http://127.0.0.1:47000",
        BridgeToken::new("ephemeral-launch-token-1234")?,
    );
    let env = build_provider_env(&config, Some(&bridge))
        .ok_or("expected synthesized environment for bridged OpenAI config")?;
    println!("Redacted env debug: {env:?}");
    println!("Bridged: {}, Elsewhere: {}", env.bridged(), env.elsewhere());
    for (name, value) in env.set_vars() {
        let shown = if name == "ANTHROPIC_AUTH_TOKEN" {
            "<redacted-bridge-token>"
        } else {
            value.as_str()
        };
        println!("  set {name}={shown}");
    }
    Ok(config)
}

fn demo_probe(config: &opensecond_model_gateway::ValidatedProviderConfig) {
    println!("\n=== 3. Mock /v1/models Probe ===");
    let mock = MockTransport::new();
    mock.on(
        Method::Get,
        "/v1/models",
        200,
        r#"{"data":[{"id":"gpt-5"},{"id":"gpt-5-mini"}]}"#,
    );
    let target = ProbeTarget::from_config(config);
    let outcome = block_on(probe_provider(&mock, &target));
    println!("Probe outcome: {outcome:?}");
    println!("Recorded request: {:?}", mock.requests());
}

fn demo_translation_and_stream() -> WalkResult<()> {
    println!("\n=== 4. Anthropic -> OpenAI Request Translation ===");
    let data_url = encode_image_data_url("image/png", b"demo-bytes");
    let raw_b64 = data_url
        .strip_prefix("data:image/png;base64,")
        .ok_or("missing data URL prefix")?;
    let request: MessagesRequest = serde_json::from_value(json!({
        "model": "claude-sonnet-5-5",
        "max_tokens": 256,
        "stream": true,
        "system": "Answer concisely.",
        "tools": [{
            "name": "mcp__docs.example__search",
            "description": "Searches docs.",
            "input_schema": { "type": "object", "properties": { "q": { "type": "string" } } }
        }],
        "messages": [{
            "role": "user",
            "content": [
                { "type": "text", "text": "Look up streams." },
                { "type": "image", "source": { "type": "base64", "media_type": "image/png", "data": raw_b64 } }
            ]
        }]
    }))?;
    let names = ToolNames::of(&request);
    let outbound = translate_request(&request, "gpt-5", Dialect::OpenAi)?;
    println!("{}", serde_json::to_string_pretty(&outbound)?);

    println!("\n=== 5. OpenAI SSE -> Anthropic SSE Stream Translation ===");
    let wire_tool_name = ToolNames::sent("mcp__docs.example__search");
    let upstream_sse = [
        format!(
            "data: {}\n\n",
            json!({ "choices": [{ "index": 0, "delta": { "reasoning_content": "Checking docs." } }] })
        ),
        format!(
            "data: {}\n\n",
            json!({ "choices": [{ "index": 0, "delta": { "content": "Searching now." } }] })
        ),
        format!(
            "data: {}\n\n",
            json!({ "choices": [{ "index": 0, "delta": {
                "tool_calls": [{ "index": 0, "id": "call_1", "function": { "name": wire_tool_name, "arguments": "{\"q\":" } }]
            } }] })
        ),
        format!(
            "data: {}\n\n",
            json!({ "choices": [{ "index": 0, "delta": {
                "tool_calls": [{ "index": 0, "function": { "arguments": "\"streams\"}" } }]
            }, "finish_reason": "tool_calls" }] })
        ),
        format!(
            "data: {}\n\n",
            json!({ "choices": [], "usage": { "prompt_tokens": 42, "completion_tokens": 11 } })
        ),
        "data: [DONE]\n\n".to_owned(),
    ]
    .concat();

    let mut translator = StreamTranslator::new("msg_demo".to_owned(), "gpt-5".to_owned(), names)
        .with_forward_reasoning(true);
    for event in translator.start() {
        print!("{}", event.to_sse());
    }
    for chunk in upstream_sse.as_bytes().chunks(17) {
        for event in translator.feed(chunk) {
            print!("{}", event.to_sse());
        }
    }
    for event in translator.end() {
        print!("{}", event.to_sse());
    }
    Ok(())
}
