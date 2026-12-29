//! Property-based invariants for `opensecond-model-gateway`.

use opensecond_model_gateway::{
    ApiKey, BridgeEndpoint, BridgeToken, HttpRequest, MAX_TOOL_NAME_LEN, ProviderKind,
    ProviderRequest, StreamTranslator, ToolNames, ValidatedProviderConfig, build_provider_env,
    is_loopback_host, validate_base_url,
};
use proptest::prelude::*;

fn valid_secret_strategy() -> impl Strategy<Value = String> {
    "[A-Za-z0-9_-]{12,64}"
}

proptest! {
    #[test]
    fn redaction_never_leaks_api_keys_or_bridge_tokens(
        key_raw in valid_secret_strategy(),
        token_raw in valid_secret_strategy(),
    ) {
        let key = ApiKey::new(&key_raw).unwrap();
        let token = BridgeToken::new(&token_raw).unwrap();

        let key_debug = format!("{key:?}");
        let token_debug = format!("{token:?}");
        prop_assert!(!key_debug.contains(&key_raw));
        prop_assert!(!token_debug.contains(&token_raw));
        prop_assert!(!key.fingerprint().contains(&key_raw));
        prop_assert!(!token.fingerprint().contains(&token_raw));

        let req = ProviderRequest {
            provider: ProviderKind::OpenAi.as_str().to_owned(),
            api_key: Some(key_raw.clone()),
            base_url: None,
            model: Some("gpt-test".to_owned()),
            fast_model: None,
            binary_path: None,
            config_dir: None,
        };
        let req_debug = format!("{req:?}");
        prop_assert!(!req_debug.contains(&key_raw));

        let http_req = HttpRequest::post("https://api.example.com/v1/models", &key_raw)
            .with_header("Authorization", format!("Bearer {token_raw}"))
            .with_header("X-Api-Key", &key_raw);
        let http_debug = format!("{http_req:?}");
        prop_assert!(!http_debug.contains(&key_raw));
        prop_assert!(!http_debug.contains(&token_raw));

        let cfg = ValidatedProviderConfig {
            provider: ProviderKind::OpenAi,
            api_key: Some(key),
            base_url: None,
            model: Some("gpt-test".to_owned()),
            fast_model: None,
            binary_path: None,
            config_dir: None,
        };
        let bridge = BridgeEndpoint::new("http://127.0.0.1:47000", token);
        let env = build_provider_env(&cfg, Some(&bridge)).unwrap();
        let env_debug = format!("{env:?}");
        prop_assert!(!env_debug.contains(&key_raw));
        prop_assert!(!env_debug.contains(&token_raw));
        prop_assert!(env.set_vars().values().all(|v| !v.contains(&key_raw)));
    }

    #[test]
    fn bridge_token_verify_matches_exact_equality(
        expected in valid_secret_strategy(),
        candidate in ".*",
    ) {
        let token = BridgeToken::new(&expected).unwrap();
        prop_assert_eq!(token.verify(&candidate), candidate == expected);
        prop_assert!(token.verify(&expected));
    }

    #[test]
    fn stream_translator_never_panics_on_arbitrary_sse_framing(
        bytes in prop::collection::vec(any::<u8>(), 0..512),
        chunk_sizes in prop::collection::vec(1usize..32, 1..24),
        forward_reasoning in any::<bool>(),
    ) {
        let mut translator = StreamTranslator::new(
            "msg_prop".to_owned(),
            "model".to_owned(),
            ToolNames::default(),
        )
        .with_forward_reasoning(forward_reasoning);
        let mut events = translator.start();
        let mut offset = 0;
        for step in chunk_sizes {
            if offset >= bytes.len() {
                break;
            }
            let end = (offset + step).min(bytes.len());
            events.extend(translator.feed(&bytes[offset..end]));
            offset = end;
        }
        if offset < bytes.len() {
            events.extend(translator.feed(&bytes[offset..]));
        }
        events.extend(translator.end());

        // Calling feed/end again after completion is a no-op and must not panic.
        prop_assert!(translator.is_done());
        prop_assert!(translator.feed(b"data: [DONE]\n\n").is_empty());
        prop_assert!(translator.end().is_empty());

        // Every terminal stream ends with either message_stop or error, never both.
        let stop_count = events.iter().filter(|e| e.name == "message_stop").count();
        let err_count = events.iter().filter(|e| e.name == "error").count();
        prop_assert_eq!(stop_count + err_count, 1);
    }

    #[test]
    fn tool_name_rewriting_always_satisfies_openai_constraints(name in ".{0,160}") {
        let wire = ToolNames::sent(&name);
        prop_assert!(!wire.is_empty());
        prop_assert!(wire.len() <= MAX_TOOL_NAME_LEN);
        prop_assert!(
            wire.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        );
    }

    #[test]
    fn plain_http_is_rejected_for_non_loopback_hosts(host in "[a-z0-9]{1,12}\\.[a-z]{2,6}") {
        prop_assume!(!is_loopback_host(&host));
        let url = format!("http://{host}/v1");
        prop_assert!(validate_base_url(&url).is_err());
    }
}
