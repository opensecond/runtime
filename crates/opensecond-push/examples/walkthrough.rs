//! End-to-end walkthrough of `opensecond-push` using a stub signer and `MockTransport`.

use data_encoding::BASE64;
use opensecond_push::block_on;
use opensecond_push::{
    Alert, ApnsClient, ApnsCredentials, ApnsDevice, ApnsEnv, ApnsToken, FcmClient,
    FcmServiceAccount, FcmToken, HttpResponse, JwtSigner, LiveActivityPayload, MockTransport,
    NotificationPriority, PEM_PRIVATE_KEY_BEGIN, PEM_PRIVATE_KEY_END, SigningError,
    build_alert_request, build_apns_jwt_input, build_live_activity_request, classify_apns_response,
    classify_fcm_response,
};
use serde_json::json;

type WalkResult<T> = Result<T, Box<dyn std::error::Error>>;

/// Deterministic non-cryptographic signer for demonstration only.
#[derive(Debug)]
struct DemoSigner;

impl JwtSigner for DemoSigner {
    fn sign_es256(&self, _pkcs8_der: &[u8], _input: &[u8]) -> Result<Vec<u8>, SigningError> {
        Ok(vec![0xAB; 64])
    }

    fn sign_rs256(&self, _pkcs8_der: &[u8], _input: &[u8]) -> Result<Vec<u8>, SigningError> {
        Ok(vec![0xCD; 256])
    }
}

fn demo_pem(label: &[u8]) -> String {
    format!(
        "{PEM_PRIVATE_KEY_BEGIN}\n{}\n{PEM_PRIVATE_KEY_END}\n",
        BASE64.encode(label)
    )
}

fn main() -> WalkResult<()> {
    let now = 1_700_000_000_u64;

    println!("=== 1. Credential Parsing & Secret Redaction ===");
    let apns_creds = ApnsCredentials::from_pem(
        "TEAM123456",
        "KEY1234567",
        "com.example.app",
        &demo_pem(b"demo-apns-pkcs8-key-material"),
    )?;
    println!("APNs credentials debug: {apns_creds:?}");

    let sa_json = json!({
        "project_id": "demo-project",
        "client_email": "push@example.com",
        "private_key_id": "kid-demo",
        "private_key": demo_pem(b"demo-fcm-pkcs8-key-material"),
    })
    .to_string();
    let fcm_account = FcmServiceAccount::from_json(&sa_json)?;
    println!("FCM service account debug: {fcm_account:?}");

    println!("\n=== 2. APNs JWT, Alert & Live Activity Requests ===");
    let device = ApnsDevice::new(ApnsToken::parse(&"0f".repeat(32))?, ApnsEnv::Production);
    let jwt_input = build_apns_jwt_input(apns_creds.key_id(), apns_creds.team_id(), now)?;
    println!("APNs JWT signing input length: {} bytes", jwt_input.len());

    let alert = Alert::new(
        "Build finished",
        &Alert::plain_text("**All checks** passed."),
    )
    .with_subtitle("main")
    .with_thread_id("ci-42")
    .with_collapse_id("build-42")
    .with_deep_link("app://builds/42")
    .with_badge(1)
    .with_priority(NotificationPriority::TimeSensitive)
    .with_data("build_id", "42");
    let alert_req = build_alert_request(&device, apns_creds.bundle_id(), "demo.jwt.sig", &alert)?;
    println!("Alert request debug: {alert_req:?}");

    let la_update = LiveActivityPayload::update(
        now,
        json!({ "title": "Deploy", "status": "working", "stepsDone": 2, "stepsTotal": 4 }),
    )
    .with_relevance_score(75);
    let la_req =
        build_live_activity_request(&device, apns_creds.bundle_id(), "demo.jwt.sig", &la_update)?;
    println!("Live Activity topic: {:?}", la_req.header("apns-topic"));

    let apns_transport = MockTransport::from_responses([
        HttpResponse::new(200, ""),
        HttpResponse::new(410, r#"{"reason":"Unregistered"}"#),
        HttpResponse::new(500, r#"{"reason":"InternalServerError"}"#),
    ]);
    let apns_client = ApnsClient::new(apns_creds, apns_transport, DemoSigner);
    println!(
        "APNs alert delivery: {:?}",
        block_on(apns_client.send_alert(&device, &alert, now))?
    );
    println!(
        "APNs live activity update: {:?}",
        block_on(apns_client.send_live_activity(&device, &la_update, now + 30))?
    );
    let la_end = LiveActivityPayload::end(
        now + 60,
        json!({ "title": "Deploy", "status": "done" }),
        Some(now + 960),
    );
    println!(
        "APNs live activity end: {:?}",
        block_on(apns_client.send_live_activity(&device, &la_end, now + 60))?
    );

    println!("\n=== 3. FCM OAuth2 Exchange & Message Delivery ===");
    let fcm_token = FcmToken::parse(&format!("dX-1:APA91b_{}", "Q".repeat(64)))?;
    let fcm_transport = MockTransport::from_responses([
        HttpResponse::new(
            200,
            r#"{"access_token":"demo-access-token","expires_in":3600}"#,
        ),
        HttpResponse::new(200, r#"{"name":"projects/demo-project/messages/1"}"#),
    ]);
    let fcm_client = FcmClient::new(fcm_account, fcm_transport, DemoSigner);
    let fcm_delivery = block_on(fcm_client.send_alert(&fcm_token, &alert, now))?;
    println!("FCM alert delivery: {fcm_delivery:?}");
    println!(
        "FCM requests sent (token + send): {}",
        fcm_client.transport().requests().len()
    );

    println!("\n=== 4. Response Classification Examples ===");
    demo_classification();
    Ok(())
}

fn demo_classification() {
    for resp in [
        HttpResponse::new(200, ""),
        HttpResponse::new(400, r#"{"reason":"DeviceTokenNotForTopic"}"#),
        HttpResponse::new(429, r#"{"reason":"TooManyRequests"}"#),
    ] {
        println!(
            "APNs {} -> {:?}",
            resp.status,
            classify_apns_response(&resp)
        );
    }
    for resp in [
        HttpResponse::new(200, r#"{"name":"projects/demo/messages/9"}"#),
        HttpResponse::new(
            404,
            r#"{"error":{"status":"NOT_FOUND","details":[{"errorCode":"UNREGISTERED"}]}}"#,
        ),
        HttpResponse::new(
            400,
            r#"{"error":{"status":"INVALID_ARGUMENT","message":"Invalid notification title"}}"#,
        ),
    ] {
        println!("FCM  {} -> {:?}", resp.status, classify_fcm_response(&resp));
    }
}
