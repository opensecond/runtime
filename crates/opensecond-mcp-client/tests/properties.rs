//! Property-based tests (`proptest`) verifying panic freedom, secret redaction, and token
//! parsing round-trip invariants.

use std::fmt::Write as _;

use opensecond_mcp_client::{
    BearerToken, HttpRequest, RequestId, extract_jsonrpc_from_sse, parse_sse_events,
    parse_token_lines,
};
use proptest::prelude::*;

fn ascii_string(bytes: Vec<u8>) -> String {
    bytes.into_iter().map(char::from).collect()
}

fn token_name_strategy() -> impl Strategy<Value = String> {
    // Visible ASCII except '=' (0x21..=0x7E without 0x3D).
    proptest::collection::vec(
        (0x21u8..=0x7Eu8).prop_filter("exclude '='", |b| *b != b'='),
        1..24,
    )
    .prop_map(ascii_string)
}

fn secret_token_strategy() -> impl Strategy<Value = String> {
    // Long enough (>= 8 bytes) so it cannot appear by coincidence in Debug scaffolding.
    proptest::collection::vec(0x21u8..=0x7Eu8, 8..48).prop_map(ascii_string)
}

proptest! {
    #[test]
    fn sse_parser_never_panics_on_arbitrary_text(input in ".*") {
        let _ = parse_sse_events(&input);
        let _ = extract_jsonrpc_from_sse(&input, &RequestId::Number(1));
    }

    #[test]
    fn sse_parser_never_panics_on_arbitrary_newlines_and_frames(
        lines in proptest::collection::vec(
            prop_oneof![
                Just(String::new()),
                ":.*".prop_map(|s| s),
                "data:.*".prop_map(|s| s),
                "event:.*".prop_map(|s| s),
                "id:.*".prop_map(|s| s),
                "retry:.*".prop_map(|s| s),
                ".*".prop_map(|s| s),
            ],
            0..32
        ),
        seps in proptest::collection::vec(prop_oneof![Just("\n"), Just("\r\n"), Just("\r")], 0..32),
    ) {
        let mut buf = String::new();
        for (i, line) in lines.iter().enumerate() {
            buf.push_str(line);
            if let Some(sep) = seps.get(i) {
                buf.push_str(sep);
            } else {
                buf.push('\n');
            }
        }
        let _ = parse_sse_events(&buf);
        let _ = extract_jsonrpc_from_sse(&buf, &RequestId::String("req-1".to_owned()));
    }

    #[test]
    fn bearer_token_and_http_request_debug_never_leak_secret(
        secret in secret_token_strategy(),
        body_suffix in "[a-zA-Z0-9]{0,16}",
    ) {
        let token = BearerToken::new(secret.clone()).expect("valid graphic ASCII token");
        let token_debug = format!("{token:?}");
        prop_assert!(!token_debug.contains(&secret));
        prop_assert!(token_debug.contains("<redacted>"));

        let req = HttpRequest::post_json(
            "https://example.test/mcp",
            format!("{{\"payload\":\"{secret}{body_suffix}\"}}"),
        )
        .with_bearer(&token)
        .with_header("Proxy-Authorization", format!("Basic {secret}"));
        let req_debug = format!("{req:?}");
        prop_assert!(!req_debug.contains(&secret));
    }

    #[test]
    fn parse_token_lines_round_trips_unique_entries(
        pairs in proptest::collection::btree_map(token_name_strategy(), secret_token_strategy(), 0..16),
        use_crlf in any::<bool>(),
    ) {
        let sep = if use_crlf { "\r\n" } else { "\n" };
        let mut text = format!("# generated token file{sep}{sep}");
        for (name, secret) in &pairs {
            // Skip names starting with '#' since those are comments when trimmed.
            if name.starts_with('#') {
                continue;
            }
            let _ = write!(text, "  {name} = {secret}  {sep}");
        }
        let parsed = parse_token_lines(&text).expect("valid token lines");
        let expected_count = pairs.keys().filter(|k| !k.starts_with('#')).count();
        prop_assert_eq!(parsed.len(), expected_count);
        for (name, secret) in &pairs {
            if name.starts_with('#') {
                continue;
            }
            prop_assert_eq!(parsed.lookup(name).map(BearerToken::expose), Some(secret.as_str()));
        }
    }
}
