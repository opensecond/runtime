//! Property-based invariants for `opensecond-push`.

use data_encoding::BASE64;
use opensecond_push::{
    APNS_TOKEN_LEN, ApnsCredentials, ApnsToken, CachedToken, FcmServiceAccount, FcmToken,
    HttpMethod, HttpRequest, MAX_FCM_TOKEN_LEN, MIN_FCM_TOKEN_LEN, PEM_PRIVATE_KEY_BEGIN,
    PEM_PRIVATE_KEY_END,
};
use proptest::prelude::*;
use serde_json::json;

proptest! {
    #[test]
    fn valid_apns_tokens_round_trip_and_redact(s in "[0-9a-f]{64}") {
        let token = ApnsToken::parse(&s).unwrap();
        prop_assert_eq!(token.as_str(), s.as_str());
        prop_assert_eq!(token.as_str().len(), APNS_TOKEN_LEN);
        let dbg = format!("{token:?}");
        prop_assert!(!dbg.contains(s.as_str()));
    }

    #[test]
    fn apns_tokens_reject_uppercase_or_wrong_length(
        prefix in "[0-9a-f]{0,63}",
        bad in "[A-Fg-z !?]",
        suffix in "[0-9a-f]{0,63}",
    ) {
        let candidate = format!("{prefix}{bad}{suffix}");
        prop_assert!(ApnsToken::parse(&candidate).is_err());
    }

    #[test]
    fn valid_fcm_tokens_round_trip_and_redact(s in "[A-Za-z0-9_:-]{32,200}") {
        let token = FcmToken::parse(&s).unwrap();
        prop_assert_eq!(token.as_str(), s.as_str());
        prop_assert!((MIN_FCM_TOKEN_LEN..=MAX_FCM_TOKEN_LEN).contains(&token.as_str().len()));
        let dbg = format!("{token:?}");
        prop_assert!(!dbg.contains(s.as_str()));
    }

    #[test]
    fn fcm_tokens_reject_whitespace_and_control_bytes(
        a in "[A-Za-z0-9]{16,64}",
        bad in "[\r\n\t /?#@]",
        b in "[A-Za-z0-9]{16,64}",
    ) {
        let candidate = format!("{a}{bad}{b}");
        prop_assert!(FcmToken::parse(&candidate).is_err());
    }

    #[test]
    fn pem_and_json_credentials_never_leak_key_bytes_in_debug(
        der in proptest::collection::vec(any::<u8>(), 16..128),
        team in "[A-Z0-9]{4,12}",
        key_id in "[A-Z0-9]{4,12}",
        project in "[a-z0-9][a-z0-9-]{2,20}",
    ) {
        let b64 = BASE64.encode(&der);
        let pem = format!("{PEM_PRIVATE_KEY_BEGIN}\n{b64}\n{PEM_PRIVATE_KEY_END}\n");

        let apns = ApnsCredentials::from_pem(&team, &key_id, "com.example.app", &pem).unwrap();
        let apns_dbg = format!("{apns:?}");
        prop_assert!(apns_dbg.contains("<redacted>"));
        prop_assert!(!apns_dbg.contains(&b64));

        let sa_json = json!({
            "project_id": project,
            "client_email": "push@example.com",
            "private_key_id": "kid-1",
            "private_key": pem,
        }).to_string();
        let fcm = FcmServiceAccount::from_json(&sa_json).unwrap();
        let fcm_dbg = format!("{fcm:?}");
        prop_assert!(fcm_dbg.contains("<redacted>"));
        prop_assert!(!fcm_dbg.contains(&b64));
    }

    #[test]
    fn http_request_debug_never_leaks_authorization_or_body(
        secret in "[A-Za-z0-9._-]{16,64}",
        body_secret in "[A-Za-z0-9._-]{16,64}",
    ) {
        let req = HttpRequest {
            method: HttpMethod::Post,
            url: "https://api.push.apple.com/3/device/00".to_owned(),
            headers: vec![("Authorization".to_owned(), format!("bearer {secret}"))],
            body: Some(body_secret.clone()),
        };
        let dbg = format!("{req:?}");
        prop_assert!(dbg.contains("<redacted>"));
        prop_assert!(!dbg.contains(&secret));
        prop_assert!(!dbg.contains(&body_secret));
    }

    #[test]
    fn cached_token_bounds_are_monotonic_and_safe(
        issued in 0_u64..10_000_000_000,
        lifetime in 0_u64..1_000_000,
        margin in 0_u64..2_000_000,
        now in 0_u64..10_001_000_000,
        secret in "[A-Za-z0-9]{16,48}",
    ) {
        let cached = CachedToken::new(&secret, issued, lifetime, margin);
        prop_assert!(cached.issued_at_unix_secs() <= cached.refresh_at_unix_secs());
        prop_assert!(cached.refresh_at_unix_secs() <= cached.expires_at_unix_secs());

        let fresh = cached.is_fresh(now);
        prop_assert_eq!(fresh, now >= cached.issued_at_unix_secs() && now < cached.refresh_at_unix_secs());
        prop_assert_eq!(cached.token_if_fresh(now).is_some(), fresh);
        if fresh {
            prop_assert!(!cached.is_expired(now));
        }
        let dbg = format!("{cached:?}");
        prop_assert!(!dbg.contains(&secret));
    }
}
