# `opensecond-push`

Zero-I/O mobile push delivery primitives for Apple Push Notification service (`APNs`) and Firebase Cloud Messaging (`FCM`) HTTP v1:

- **Validated push types** (`types.rs`): `ApnsEnv` (`Sandbox`, `Production`), redacted `ApnsToken` (64 lowercase hex digits), redacted `LiveActivityToken` (even 64..=1024 lowercase hex digits), redacted `FcmToken` (32..=4096 safe ASCII bytes), `ApnsDevice`, `Alert` (with `UTF-16` body truncation, Markdown stripping, priority/interruption mapping, deep link, thread/collapse id, deterministic data map), `LiveActivityEvent` / `LiveActivityPayload`, and `Delivery` (`Delivered`, `Gone`, `Failed`).
- **Credential parsing & secret redaction** (`keys.rs`): strict single-block PKCS #8 PEM decoding into `Zeroizing<Vec<u8>>` for `ApnsCredentials` and Google `FcmServiceAccount`, HTTPS-or-loopback `token_uri` validation, and redacted `Debug`.
- **Pluggable JWT signing & token caching** (`jwt.rs`): `JwtSigner` (`ES256` / `RS256`), unpadded base64url `JWS` input & compact assembly, and explicit-timestamp `CachedToken` expiry/refresh tracking with clock-rollback protection.
- **Pluggable HTTP seam** (`http.rs`): `PushHttpTransport`, redacted `HttpRequest` / `HttpResponse`, FIFO `MockTransport`, and `block_on`.
- **APNs & FCM codecs and clients** (`apns.rs`, `fcm.rs`): pure request/payload builders, structured response classifiers (`Delivered` / `Gone` / `Failed`), and high-level `ApnsClient` / `FcmClient` with automatic token-cache invalidation on `ExpiredProviderToken` / `401`.

## Reading order

| Step | File | What it defines |
| --- | --- | --- |
| 1 | [`src/error.rs`](src/error.rs) | `#[non_exhaustive]` typed error enums (`PushError`, `TokenError`, `CredentialError`, `SigningError`, `TransportError`) |
| 2 | [`src/types.rs`](src/types.rs) | Tokens, environments, `Alert`, `LiveActivityPayload`, `NotificationPriority`, and `Delivery` |
| 3 | [`src/keys.rs`](src/keys.rs) | Strict PKCS #8 PEM decoder, `ApnsCredentials`, and `FcmServiceAccount` |
| 4 | [`src/jwt.rs`](src/jwt.rs) | `JwtSigner`, `build_apns_jwt_input`, `build_fcm_jwt_input`, `assemble_jwt`, and `CachedToken` |
| 5 | [`src/http.rs`](src/http.rs) | `PushHttpTransport`, redacted `HttpRequest`/`HttpResponse`, `MockTransport`, and `block_on` |
| 6 | [`src/apns.rs`](src/apns.rs) | APNs alert & live-activity request builders, `classify_apns_response`, and `ApnsClient` |
| 7 | [`src/fcm.rs`](src/fcm.rs) | FCM OAuth2 exchange helpers, v1 message builder, `classify_fcm_response`, and `FcmClient` |

Then read [`docs/CONCEPTS.md`](docs/CONCEPTS.md) for protocol rules and secret-handling invariants, [`docs/ADR-0001-push-delivery.md`](docs/ADR-0001-push-delivery.md) for architectural trade-offs, and run [`examples/walkthrough.rs`](examples/walkthrough.rs) with `cargo run -p opensecond-push --example walkthrough`.

## Minimal snippet

```rust
use opensecond_push::{
    Alert, ApnsClient, ApnsCredentials, ApnsDevice, ApnsEnv, ApnsToken, Delivery, HttpResponse,
    JwtSigner, MockTransport, SigningError, block_on,
};

struct StubSigner;
impl JwtSigner for StubSigner {
    fn sign_es256(&self, _der: &[u8], _input: &[u8]) -> Result<Vec<u8>, SigningError> {
        Ok(vec![0x11; 64])
    }
    fn sign_rs256(&self, _der: &[u8], _input: &[u8]) -> Result<Vec<u8>, SigningError> {
        Ok(vec![0x22; 256])
    }
}

let creds = ApnsCredentials::from_der("TEAM123456", "KEY1234567", "com.example.app", vec![1, 2, 3])?;
let transport = MockTransport::from_responses([HttpResponse::new(200, "")]);
let client = ApnsClient::new(creds, transport, StubSigner);
let device = ApnsDevice::new(ApnsToken::parse(&"a".repeat(64))?, ApnsEnv::Sandbox);
let delivery = block_on(client.send_alert(&device, &Alert::new("Hello", "Ready"), 1_700_000_000))?;
assert_eq!(delivery, Delivery::Delivered);
# Ok::<(), opensecond_push::PushError>(())
```

## What it doesn't do

- **Zero I/O, zero sockets, zero ambient clock.** Callers supply the HTTPS/HTTP/2 transport, signing backend (`ring`, `p256`, `rsa`, KMS/HSM), and Unix-second timestamps.
- **No persistence or device registry.** When delivery returns `Delivery::Gone`, the caller is responsible for removing the stored token.
- **No retry loop or backoff scheduler.** Transient `Delivery::Failed` outcomes and `TransportError`s are returned directly so the caller's job queue can apply policy.
