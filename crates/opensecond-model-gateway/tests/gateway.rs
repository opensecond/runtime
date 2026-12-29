//! Integration tests exercising `opensecond-model-gateway` end to end.

use opensecond_model_gateway::{
    ANTHROPIC_VERSION, ApiKey, BridgeEndpoint, BridgeToken, Dialect, MAX_TOOL_NAME_LEN,
    MessagesRequest, Method, MockTransport, ModelInfo, OLLAMA_SINCE, OLLAMA_TOKEN, ProbeOutcome,
    ProbeTarget, ProviderKind, ProviderRequest, StreamTranslator, ToolNames, block_on,
    build_provider_env, encode_image_data_url, estimate_tokens, probe_provider, translate_reply,
    translate_request, validate_for_save,
};
use serde_json::{Value, json};

#[test]
fn end_to_end_openai_bridge_config_env_probe_and_translation() {
    let config = validate_for_save(&ProviderRequest {
        provider: ProviderKind::OpenAi.as_str().to_owned(),
        api_key: Some("sk-proj-integration-secret-1".to_owned()),
        base_url: None,
        model: Some("gpt-5".to_owned()),
        fast_model: Some("gpt-5-mini".to_owned()),
        binary_path: None,
        config_dir: None,
    })
    .unwrap();

    // Bridged provider env never leaks upstream API key.
    let token = BridgeToken::new("launch-bridge-tok-0001").unwrap();
    let bridge = BridgeEndpoint::new("http://127.0.0.1:41234", token.clone());
    let env = build_provider_env(&config, Some(&bridge)).unwrap();
    assert!(env.bridged());
    assert!(env.elsewhere());
    assert!(env.models_overridden());
    assert_eq!(
        env.get("ANTHROPIC_BASE_URL"),
        Some("http://127.0.0.1:41234")
    );
    assert_eq!(env.get("ANTHROPIC_API_KEY"), Some(""));
    assert_eq!(env.get("ANTHROPIC_DEFAULT_HAIKU_MODEL"), Some("gpt-5-mini"));
    assert!(
        env.set_vars()
            .values()
            .all(|v| !v.contains("integration-secret"))
    );
    assert!(token.verify(env.get("ANTHROPIC_AUTH_TOKEN").unwrap()));
    assert!(!format!("{env:?}").contains("launch-bridge-tok-0001"));

    // Probe OpenAI /v1/models through MockTransport.
    let mock = MockTransport::new();
    mock.on(
        Method::Get,
        "/v1/models",
        200,
        r#"{"data":[{"id":"gpt-5"},{"id":"gpt-5-mini"}]}"#,
    );
    let outcome = block_on(probe_provider(&mock, &ProbeTarget::from_config(&config)));
    assert_eq!(
        outcome,
        ProbeOutcome::Accepted(vec![
            ModelInfo {
                id: "gpt-5".to_owned(),
                display_name: None,
            },
            ModelInfo {
                id: "gpt-5-mini".to_owned(),
                display_name: None,
            },
        ])
    );
    let recorded = mock.requests();
    assert_eq!(recorded.len(), 1);
    assert!(!format!("{:?}", recorded[0]).contains("integration-secret"));
}

#[test]
fn end_to_end_tool_name_round_trip_request_reply_and_stream() {
    // Translate request with a non-conforming MCP tool name and an inline PNG image.
    let data_url = encode_image_data_url("image/png", b"png!");
    let b64 = data_url.strip_prefix("data:image/png;base64,").unwrap();
    let original_tool = format!("mcp__server.name__{}", "long".repeat(20));
    let request: MessagesRequest = serde_json::from_value(json!({
        "model": "claude-opus-5-5",
        "max_tokens": 512,
        "system": "Be concise.",
        "tools": [{
            "name": original_tool,
            "description": "Search tool",
            "input_schema": { "type": "object" },
        }],
        "tool_choice": { "type": "tool", "name": original_tool, "disable_parallel_tool_use": true },
        "messages": [{
            "role": "user",
            "content": [
                { "type": "text", "text": "Inspect this image" },
                { "type": "image", "source": { "type": "base64", "media_type": "image/png", "data": b64 } },
            ],
        }],
    }))
    .unwrap();

    let names = ToolNames::of(&request);
    let outbound = translate_request(&request, "gpt-5", Dialect::OpenAi).unwrap();
    assert!(estimate_tokens(&outbound) > 0);
    assert_eq!(outbound["max_completion_tokens"], 512);
    assert_eq!(outbound["parallel_tool_calls"], false);
    let wire_name = outbound["tools"][0]["function"]["name"].as_str().unwrap();
    assert!(wire_name.len() <= MAX_TOOL_NAME_LEN);
    assert_eq!(outbound["tool_choice"]["function"]["name"], wire_name);
    assert_eq!(names.original(wire_name), original_tool);

    // Non-streaming reply restores the original tool name and computes cached tokens.
    let reply = translate_reply(
        &json!({
            "choices": [{
                "finish_reason": "stop",
                "message": {
                    "role": "assistant",
                    "content": "Done.",
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": { "name": wire_name, "arguments": "{\"q\":\"hi\"}" },
                    }],
                },
            }],
            "usage": {
                "prompt_tokens": 50,
                "completion_tokens": 12,
                "prompt_tokens_details": { "cached_tokens": 30 },
            },
        }),
        "msg_int",
        "gpt-5",
        &names,
    );
    assert_eq!(reply["stop_reason"], "tool_use");
    assert_eq!(reply["content"][1]["name"], original_tool);
    assert_eq!(reply["usage"]["input_tokens"], 20);
    assert_eq!(reply["usage"]["cache_read_input_tokens"], 30);

    // Streaming reply restores tool name across fragmented chunks.
    let sse = [
        format!(
            "data: {}\n\n",
            json!({ "choices": [{ "index": 0, "delta": {
                "tool_calls": [{ "index": 0, "id": "call_9", "function": { "name": wire_name, "arguments": "{\"k\":" } }]
            } }] })
        ),
        format!(
            "data: {}\n\n",
            json!({ "choices": [{ "index": 0, "delta": {
                "tool_calls": [{ "index": 0, "function": { "arguments": "1}" } }]
            }, "finish_reason": "tool_calls" }] })
        ),
        "data: [DONE]\n\n".to_owned(),
    ]
    .concat();
    let mut translator = StreamTranslator::new("msg_s".to_owned(), "gpt-5".to_owned(), names);
    let mut events = translator.start();
    for chunk in sse.as_bytes().chunks(11) {
        events.extend(translator.feed(chunk));
    }
    events.extend(translator.end());
    assert!(translator.is_done());
    assert_eq!(events.last().unwrap().name, "message_stop");
    let tool_start = events
        .iter()
        .find(|e| e.data["content_block"]["type"] == "tool_use")
        .unwrap();
    assert_eq!(tool_start.data["content_block"]["name"], original_tool);
}

#[test]
fn probe_covers_ollama_anthropic_and_auth_refusal_paths() {
    let mock = MockTransport::new();
    mock.on(Method::Get, "/api/version", 200, r#"{"version":"0.14.2"}"#)
        .on(
            Method::Get,
            "/api/tags",
            200,
            r#"{"models":[{"name":"qwen3-coder:latest"}]}"#,
        );
    let ollama_cfg = validate_for_save(&ProviderRequest {
        provider: ProviderKind::Ollama.as_str().to_owned(),
        api_key: None,
        base_url: None,
        model: Some("qwen3-coder:latest".to_owned()),
        fast_model: None,
        binary_path: None,
        config_dir: None,
    })
    .unwrap();
    assert_eq!(
        build_provider_env(&ollama_cfg, None)
            .unwrap()
            .get("ANTHROPIC_AUTH_TOKEN"),
        Some(OLLAMA_TOKEN)
    );
    assert_eq!(
        block_on(probe_provider(
            &mock,
            &ProbeTarget::from_config(&ollama_cfg)
        )),
        ProbeOutcome::Accepted(vec![ModelInfo {
            id: "qwen3-coder:latest".to_owned(),
            display_name: None,
        }])
    );

    let refused = MockTransport::new();
    refused.on(Method::Get, "/v1/models", 401, r#"{"error":"bad key"}"#);
    let anthropic_target = ProbeTarget::new(
        ProviderKind::Anthropic,
        None,
        Some(ApiKey::for_provider(ProviderKind::Anthropic, "sk-ant-api03-abcdef12").unwrap()),
    );
    assert_eq!(
        block_on(probe_provider(&refused, &anthropic_target)),
        ProbeOutcome::Refused { status: 401 }
    );
    assert_eq!(
        refused.requests()[0].header("anthropic-version"),
        Some(ANTHROPIC_VERSION)
    );

    let too_old = MockTransport::new();
    too_old.on(Method::Get, "/api/version", 200, r#"{"version":"0.12.0"}"#);
    assert_eq!(
        block_on(probe_provider(
            &too_old,
            &ProbeTarget::from_config(&ollama_cfg)
        )),
        ProbeOutcome::TooOld {
            version: "0.12.0".to_owned(),
            required: OLLAMA_SINCE,
        }
    );

    let custom = MockTransport::new();
    custom.on(Method::Get, "/v1/models", 404, "not found");
    let custom_target = ProbeTarget::new(
        ProviderKind::CustomAnthropic,
        Some("https://gateway.example".to_owned()),
        Some(ApiKey::new("gateway-token-1234").unwrap()),
    );
    assert_eq!(
        block_on(probe_provider(&custom, &custom_target)),
        ProbeOutcome::Accepted(Vec::<ModelInfo>::new())
    );
    assert!(!Value::Null.is_object());
}
