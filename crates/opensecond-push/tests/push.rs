//! Golden integration tests for `opensecond-push`: APNs alerts, live activities, FCM `OAuth2`
//! and HTTP v1 messages, token-cache rotation, and response classification.

use std::sync::atomic::{AtomicUsize, Ordering};

use data_encoding::{BASE64, BASE64URL_NOPAD};
use opensecond_push::{
    APNS_JWT_RENEWAL_SECS, APNS_PRODUCTION_HOST, APNS_SANDBOX_HOST, Alert, ApnsClient,
    ApnsCredentials, ApnsDevice, ApnsEnv, ApnsToken, DEFAULT_FCM_SEND_BASE, Delivery, FcmClient,
    FcmServiceAccount, FcmToken, HttpMethod, HttpResponse, JWT_BEARER_GRANT_TYPE, JwtSigner,
    LIVE_ACTIVITY_END_KEPT_SECS, LIVE_ACTIVITY_STALE_SECS, LiveActivityPayload, LiveActivityToken,
    MockTransport, NotificationPriority, PEM_PRIVATE_KEY_BEGIN, PEM_PRIVATE_KEY_END, SigningError,
    block_on, build_alert_request, build_live_activity_request,
    build_live_activity_request_for_token, build_message_request, build_token_exchange_request,
    classify_apns_response, classify_fcm_response, parse_token_exchange_response,
};
use serde_json::{Value, json};

#[derive(Debug, Default)]
struct CountingSigner {
    es256_calls: AtomicUsize,
    rs256_calls: AtomicUsize,
}

impl JwtSigner for CountingSigner {
    fn sign_es256(&self, _pkcs8_der: &[u8], input: &[u8]) -> Result<Vec<u8>, SigningError> {
        let count = self.es256_calls.fetch_add(1, Ordering::SeqCst);
        let mut sig = vec![u8::try_from(count).unwrap_or(0); 64];
        sig[0] ^= input.first().copied().unwrap_or(0);
        Ok(sig)
    }

    fn sign_rs256(&self, _pkcs8_der: &[u8], _input: &[u8]) -> Result<Vec<u8>, SigningError> {
        let count = self.rs256_calls.fetch_add(1, Ordering::SeqCst);
        Ok(vec![u8::try_from(count + 1).unwrap_or(1); 256])
    }
}

fn make_pem(der: &[u8]) -> String {
    format!(
        "{PEM_PRIVATE_KEY_BEGIN}\n{}\n{PEM_PRIVATE_KEY_END}\n",
        BASE64.encode(der)
    )
}

#[expect(clippy::unwrap_used, reason = "valid static test fixture token")]
fn sample_apns_device(env: ApnsEnv) -> ApnsDevice {
    ApnsDevice::new(ApnsToken::parse(&"ab".repeat(32)).unwrap(), env)
}

#[expect(clippy::unwrap_used, reason = "valid static test fixture token")]
fn sample_fcm_token() -> FcmToken {
    FcmToken::parse(&format!("fcm:APA91b_{}", "x".repeat(48))).unwrap()
}

fn sample_alert() -> Alert {
    Alert::new("Deploy ready", "Version 2.4 is live")
        .with_subtitle("production")
        .with_thread_id("room-7")
        .with_collapse_id("deploy-7")
        .with_deep_link("app://rooms/7")
        .with_badge(3)
        .with_sound(Some("chime.caf"))
        .with_priority(NotificationPriority::TimeSensitive)
        .with_mutable_content(true)
        .with_category("DEPLOY")
        .with_data("aps", "must-not-override")
        .with_data("env", "prod")
}

#[test]
fn golden_apns_alert_request_and_payload() {
    let device = sample_apns_device(ApnsEnv::Production);
    let req = build_alert_request(
        &device,
        "com.example.app",
        "jwt.header.sig",
        &sample_alert(),
    )
    .unwrap();

    assert_eq!(req.method, HttpMethod::Post);
    assert_eq!(
        req.url,
        format!("{APNS_PRODUCTION_HOST}/3/device/{}", device.token.as_str())
    );
    assert_eq!(req.header("authorization"), Some("bearer jwt.header.sig"));
    assert_eq!(req.header("apns-topic"), Some("com.example.app"));
    assert_eq!(req.header("apns-push-type"), Some("alert"));
    assert_eq!(req.header("apns-priority"), Some("10"));
    assert_eq!(req.header("apns-collapse-id"), Some("deploy-7"));
    assert_eq!(req.header("content-type"), Some("application/json"));

    let body: Value = serde_json::from_str(req.body.as_deref().unwrap()).unwrap();
    assert_eq!(
        body,
        json!({
            "aps": {
                "alert": {
                    "title": "Deploy ready",
                    "subtitle": "production",
                    "body": "Version 2.4 is live",
                },
                "thread-id": "room-7",
                "badge": 3,
                "sound": "chime.caf",
                "category": "DEPLOY",
                "interruption-level": "time-sensitive",
                "mutable-content": 1,
            },
            "link": "app://rooms/7",
            "env": "prod",
        })
    );
}

#[test]
fn golden_apns_passive_silent_uses_sandbox_and_priority_5() {
    let device = sample_apns_device(ApnsEnv::Sandbox);
    let alert = Alert::new("Quiet note", "FYI")
        .with_sound(None::<&str>)
        .with_priority(NotificationPriority::Passive);
    let req = build_alert_request(&device, "com.example.dev", "tok", &alert).unwrap();

    assert!(req.url.starts_with(APNS_SANDBOX_HOST));
    assert_eq!(req.header("apns-priority"), Some("5"));
    assert_eq!(req.header("apns-collapse-id"), None);

    let body: Value = serde_json::from_str(req.body.as_deref().unwrap()).unwrap();
    assert!(body["aps"].get("sound").is_none());
    assert_eq!(body["aps"]["interruption-level"], "passive");
}

#[test]
fn golden_live_activity_update_and_end_requests() {
    let now = 1_700_000_000_u64;
    let device = sample_apns_device(ApnsEnv::Production);
    let update = LiveActivityPayload::update(now, json!({"step": 2, "status": "working"}))
        .with_relevance_score(120);
    let update_req =
        build_live_activity_request(&device, "com.example.app", "jwt", &update).unwrap();

    assert_eq!(
        update_req.header("apns-topic"),
        Some("com.example.app.push-type.liveactivity")
    );
    assert_eq!(update_req.header("apns-push-type"), Some("liveactivity"));
    assert_eq!(update_req.header("apns-priority"), Some("5"));
    assert_eq!(
        update_req.header("apns-expiration"),
        Some((now + LIVE_ACTIVITY_STALE_SECS).to_string().as_str())
    );
    let update_body: Value = serde_json::from_str(update_req.body.as_deref().unwrap()).unwrap();
    assert_eq!(
        update_body,
        json!({
            "aps": {
                "timestamp": now,
                "event": "update",
                "stale-date": now + LIVE_ACTIVITY_STALE_SECS,
                "relevance-score": 100,
                "content-state": {"step": 2, "status": "working"},
            }
        })
    );

    let la_token = LiveActivityToken::parse(&"cd".repeat(80)).unwrap();
    let end = LiveActivityPayload::end(now, json!({"status": "done"}), Some(now + 900));
    let end_req = build_live_activity_request_for_token(
        &la_token,
        ApnsEnv::Production,
        "com.example.app",
        "jwt",
        &end,
    )
    .unwrap();
    assert!(end_req.url.ends_with(la_token.as_str()));
    assert_eq!(end_req.header("apns-priority"), Some("10"));
    assert_eq!(
        end_req.header("apns-expiration"),
        Some((now + LIVE_ACTIVITY_END_KEPT_SECS).to_string().as_str())
    );
    let end_body: Value = serde_json::from_str(end_req.body.as_deref().unwrap()).unwrap();
    assert_eq!(end_body["aps"]["event"], "end");
    assert_eq!(end_body["aps"]["dismissal-date"], now + 900);
}

#[test]
fn apns_response_classification_matrix() {
    assert_eq!(
        classify_apns_response(&HttpResponse::new(200, "")),
        Delivery::Delivered
    );
    assert_eq!(
        classify_apns_response(&HttpResponse::new(410, "")),
        Delivery::Gone
    );
    for reason in ["BadDeviceToken", "Unregistered", "DeviceTokenNotForTopic"] {
        let resp = HttpResponse::new(400, format!(r#"{{"reason":"{reason}"}}"#));
        assert_eq!(classify_apns_response(&resp), Delivery::Gone, "{reason}");
    }
    let failed = classify_apns_response(&HttpResponse::new(
        403,
        r#"{"reason":"ExpiredProviderToken"}"#,
    ));
    assert_eq!(
        failed,
        Delivery::Failed("APNs 403: ExpiredProviderToken".to_owned())
    );
    assert!(classify_apns_response(&HttpResponse::new(503, "Service Unavailable")).is_failed());
}

#[test]
fn apns_client_caches_and_rotates_jwt_and_invalidates_on_expired() {
    let creds = ApnsCredentials::from_pem(
        "TEAM123456",
        "KEY1234567",
        "com.example.app",
        &make_pem(b"apns-der-key"),
    )
    .unwrap();
    let transport = MockTransport::from_responses([
        HttpResponse::new(200, ""),
        HttpResponse::new(200, ""),
        HttpResponse::new(403, r#"{"reason":"ExpiredProviderToken"}"#),
        HttpResponse::new(200, ""),
        HttpResponse::new(200, ""),
    ]);
    let signer = CountingSigner::default();
    let client = ApnsClient::new(creds, transport, signer);
    let device = sample_apns_device(ApnsEnv::Production);
    let alert = Alert::new("Hi", "Body");

    let t0 = 1_700_000_000_u64;
    assert_eq!(
        block_on(client.send_alert(&device, &alert, t0)).unwrap(),
        Delivery::Delivered
    );
    // Within 50-minute renewal window: JWT is reused without re-signing.
    assert_eq!(
        block_on(client.send_alert(&device, &alert, t0 + APNS_JWT_RENEWAL_SECS - 1)).unwrap(),
        Delivery::Delivered
    );
    // At 50 minutes: re-signs, then receives ExpiredProviderToken which clears the cache.
    assert!(
        block_on(client.send_alert(&device, &alert, t0 + APNS_JWT_RENEWAL_SECS))
            .unwrap()
            .is_failed()
    );
    // Next send must re-sign immediately because ExpiredProviderToken invalidated the cache.
    assert_eq!(
        block_on(client.send_alert(&device, &alert, t0 + APNS_JWT_RENEWAL_SECS + 1)).unwrap(),
        Delivery::Delivered
    );
    // Follow-up send reuses the newly minted JWT.
    assert_eq!(
        block_on(client.send_alert(&device, &alert, t0 + APNS_JWT_RENEWAL_SECS + 2)).unwrap(),
        Delivery::Delivered
    );

    let reqs = client.transport().requests();
    assert_eq!(reqs.len(), 5);
    assert_eq!(
        reqs[0].header("authorization"),
        reqs[1].header("authorization")
    );
    assert_ne!(
        reqs[1].header("authorization"),
        reqs[2].header("authorization")
    );
    assert_ne!(
        reqs[2].header("authorization"),
        reqs[3].header("authorization")
    );
    assert_eq!(
        reqs[3].header("authorization"),
        reqs[4].header("authorization")
    );
}

#[test]
fn golden_fcm_token_exchange_and_message_payload() {
    let exchange =
        build_token_exchange_request("https://oauth2.googleapis.com/token", "hdr.clm.sig").unwrap();
    assert_eq!(exchange.method, HttpMethod::Post);
    assert_eq!(
        exchange.header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
    let pairs: Vec<(String, String)> =
        form_urlencoded::parse(exchange.body.as_deref().unwrap().as_bytes())
            .into_owned()
            .collect();
    assert_eq!(
        pairs,
        vec![
            ("grant_type".to_owned(), JWT_BEARER_GRANT_TYPE.to_owned()),
            ("assertion".to_owned(), "hdr.clm.sig".to_owned()),
        ]
    );

    let token_resp = HttpResponse::new(200, r#"{"access_token":"ya29.demo","expires_in":3600}"#);
    let cached = parse_token_exchange_response(&token_resp, 1_000, Some("svc@example")).unwrap();
    assert_eq!(cached.refresh_at_unix_secs(), 4_300);
    assert_eq!(cached.expires_at_unix_secs(), 4_600);

    let fcm_token = sample_fcm_token();
    let send_url = format!("{DEFAULT_FCM_SEND_BASE}/v1/projects/demo-proj/messages:send");
    let msg_req =
        build_message_request(&send_url, "ya29.demo", &fcm_token, &sample_alert()).unwrap();
    assert_eq!(msg_req.header("authorization"), Some("Bearer ya29.demo"));
    assert_eq!(msg_req.header("content-type"), Some("application/json"));

    let body: Value = serde_json::from_str(msg_req.body.as_deref().unwrap()).unwrap();
    assert_eq!(
        body,
        json!({
            "message": {
                "token": fcm_token.as_str(),
                "notification": {
                    "title": "Deploy ready",
                    "body": "Version 2.4 is live",
                },
                "data": {
                    "aps": "must-not-override",
                    "collapse_id": "deploy-7",
                    "env": "prod",
                    "group": "room-7",
                    "link": "app://rooms/7",
                    "priority": "time_sensitive",
                    "subtitle": "production",
                    "thread": "room-7",
                },
                "android": {
                    "priority": "high",
                    "collapse_key": "deploy-7",
                    "notification": {
                        "notification_priority": "PRIORITY_MAX",
                        "tag": "room-7",
                        "sound": "chime.caf",
                        "notification_count": 3,
                    },
                },
            }
        })
    );
}

#[test]
fn fcm_response_classification_matrix() {
    assert_eq!(
        classify_fcm_response(&HttpResponse::new(200, r#"{"name":"messages/1"}"#)),
        Delivery::Delivered
    );
    assert_eq!(
        classify_fcm_response(&HttpResponse::new(
            404,
            r#"{"error":{"status":"NOT_FOUND","details":[{"errorCode":"UNREGISTERED"}]}}"#
        )),
        Delivery::Gone
    );
    assert_eq!(
        classify_fcm_response(&HttpResponse::new(
            403,
            r#"{"error":{"status":"SENDER_ID_MISMATCH","message":"SenderId mismatch"}}"#
        )),
        Delivery::Gone
    );
    assert_eq!(
        classify_fcm_response(&HttpResponse::new(
            400,
            r#"{"error":{"status":"INVALID_ARGUMENT","message":"The registration token is not a valid FCM registration token"}}"#
        )),
        Delivery::Gone
    );
    // Non-token INVALID_ARGUMENT must NOT delete the device token.
    let bad_payload = classify_fcm_response(&HttpResponse::new(
        400,
        r#"{"error":{"status":"INVALID_ARGUMENT","message":"Invalid JSON payload received"}}"#,
    ));
    assert!(bad_payload.is_failed());
    assert!(
        classify_fcm_response(&HttpResponse::new(
            503,
            r#"{"error":{"status":"UNAVAILABLE","message":"Try again"}}"#
        ))
        .is_failed()
    );
}

#[test]
fn fcm_client_caches_oauth_token_and_refreshes_on_401_or_expiry() {
    let sa_json = json!({
        "project_id": "demo-proj",
        "client_email": "push@example.com",
        "private_key_id": "kid-1",
        "private_key": make_pem(b"fcm-rsa-der"),
    })
    .to_string();
    let account = FcmServiceAccount::from_json(&sa_json).unwrap();
    let transport = MockTransport::from_responses([
        HttpResponse::new(200, r#"{"access_token":"tok-1","expires_in":3600}"#),
        HttpResponse::new(200, r#"{"name":"messages/1"}"#),
        HttpResponse::new(401, r#"{"error":{"status":"UNAUTHENTICATED"}}"#),
        HttpResponse::new(200, r#"{"access_token":"tok-2","expires_in":3600}"#),
        HttpResponse::new(200, r#"{"name":"messages/2"}"#),
        HttpResponse::new(200, r#"{"access_token":"tok-3","expires_in":3600}"#),
        HttpResponse::new(200, r#"{"name":"messages/3"}"#),
    ]);
    let client = FcmClient::new(account, transport, CountingSigner::default());
    let token = sample_fcm_token();
    let alert = Alert::new("Hello", "Android");

    let t0 = 1_700_000_000_u64;
    // Exchanges tok-1 and sends message 1.
    assert_eq!(
        block_on(client.send_alert(&token, &alert, t0)).unwrap(),
        Delivery::Delivered
    );
    // Reuses tok-1; 401 invalidates cache.
    assert!(
        block_on(client.send_alert(&token, &alert, t0 + 10))
            .unwrap()
            .is_failed()
    );
    // Re-exchanges tok-2 and sends message 2.
    assert_eq!(
        block_on(client.send_alert(&token, &alert, t0 + 20)).unwrap(),
        Delivery::Delivered
    );
    // Past refresh margin (3600 - 300 = 3300 s after t0 + 20): exchanges tok-3.
    assert_eq!(
        block_on(client.send_alert(&token, &alert, t0 + 20 + 3_300)).unwrap(),
        Delivery::Delivered
    );

    let reqs = client.transport().requests();
    assert_eq!(reqs.len(), 7);
    // Verify the first OAuth2 assertion JWT decodes with expected RS256 claims.
    let pairs: std::collections::BTreeMap<String, String> =
        form_urlencoded::parse(reqs[0].body.as_deref().unwrap().as_bytes())
            .into_owned()
            .collect();
    let assertion = pairs.get("assertion").unwrap();
    let parts: Vec<&str> = assertion.split('.').collect();
    assert_eq!(parts.len(), 3);
    let hdr: Value =
        serde_json::from_slice(&BASE64URL_NOPAD.decode(parts[0].as_bytes()).unwrap()).unwrap();
    assert_eq!(hdr["alg"], "RS256");
    assert_eq!(hdr["kid"], "kid-1");
    assert_eq!(reqs[4].header("authorization"), Some("Bearer tok-2"));
    assert_eq!(reqs[6].header("authorization"), Some("Bearer tok-3"));
}
