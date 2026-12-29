# Concepts & Invariants

`opensecond-push` isolates mobile push protocol encoding, credential parsing, token caching, and response classification from networking, cryptography, and storage.

## 1. APNs HTTP/2 & Provider JWT Rotation

APNs authenticates requests using a compact `ES256` JWT carrying:

- Header: `{"alg":"ES256","kid":"<key_id>"}`
- Claims: `{"iss":"<team_id>","iat":<unix_secs>}`

Apple accepts a provider JWT for up to 60 minutes (`APNS_JWT_MAX_AGE_SECS = 3600`). `ApnsClient` proactively rotates tokens every 50 minutes (`APNS_JWT_RENEWAL_SECS = 3000`, refresh margin `600` s) to absorb clock skew and avoid hitting Apple's expiry window mid-burst. If Apple still returns `ExpiredProviderToken`, `ApnsClient` clears its cache immediately so the next request mints a new token.

Alert requests target `POST /3/device/<token>` on:

- Sandbox: `https://api.sandbox.push.apple.com`
- Production: `https://api.push.apple.com`

Required headers: `authorization: bearer <jwt>`, `apns-topic: <bundle_id>`, `apns-push-type: alert`, `apns-priority` (`"5"` for `Passive`, `"10"` for `Normal` / `TimeSensitive`), and optional `apns-collapse-id`. The reserved top-level `"aps"` payload key is always derived from typed `Alert` fields and cannot be overwritten by `Alert::data`.

## 2. Live Activity Payload Rules

APNs live-activity pushes target the same gateway with:

- `apns-topic: <bundle_id>.push-type.liveactivity`
- `apns-push-type: liveactivity`
- `apns-priority: "10"` when `urgent` is `true` or `event` is `End`; `"5"` for routine `Update`s
- `apns-expiration`: defaults to `timestamp + 3600` (1 hour) for `Update`, or `timestamp + 28800` (8 hours) for `End`

Because real iOS live-activity tokens are variable-length and longer than standard 64-hex device tokens, `LiveActivityToken` accepts even lengths in `64..=1024` lowercase hex digits and pairs with `build_live_activity_request_for_token` / `ApnsClient::send_live_activity_for_token`.

## 3. FCM HTTP v1 OAuth2 Token Lifecycle

FCM HTTP v1 exchanges an `RS256` JWT-bearer assertion (RFC 7523) for a short-lived OAuth2 access token:

1. Build assertion header (`alg: "RS256"`, `typ: "JWT"`, optional `kid`) and claims (`iss: client_email`, `scope: firebase.messaging`, `aud: token_uri`, `iat`, `exp: iat + 3600`).
2. `POST` `application/x-www-form-urlencoded` body (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=<jwt>`) to `token_uri`.
3. Parse `access_token` and `expires_in` (defaulting to `3600` s when missing or non-positive) into a `CachedToken` bound to `client_email`.
4. Refresh proactively 5 minutes (`FCM_TOKEN_RENEW_BEFORE_EXPIRY_SECS = 300`) before expiry.
5. Invalidate the cache on `401 Unauthorized` from `messages:send`.

### Clock-Rollback Safety

`CachedToken::is_fresh(now)` requires `issued_at <= now < refresh_at`. If the caller's clock steps backwards before `issued_at`, the token is treated as stale and refreshed rather than reused indefinitely.

## 4. Token-Gone Semantics

Callers delete a stored device token **only** on `Delivery::Gone`, and retain it on `Delivery::Failed`:

- **APNs -> `Gone`:** HTTP status `410`, or structured JSON `reason` equal to `BadDeviceToken`, `Unregistered`, or `DeviceTokenNotForTopic`.
- **FCM -> `Gone`:** structured `error.status` or `error.details[].errorCode` equal to `UNREGISTERED` or `SENDER_ID_MISMATCH`, or `INVALID_ARGUMENT` whose message specifically identifies an invalid registration token (`"registration token"` or `"not a valid fcm"`).
- **Non-token `INVALID_ARGUMENT` -> `Failed`:** malformed notification payloads must not erase healthy device tokens.

## 5. Secret Redaction & Key Handling Guarantees

- `parse_pkcs8_pem` accepts only a single PKCS #8 `PRIVATE KEY` PEM block (`PEM_PRIVATE_KEY_BEGIN` / `PEM_PRIVATE_KEY_END`) with line breaks around the base64 body, rejecting `RSA PRIVATE KEY`, `EC PRIVATE KEY`, duplicate blocks, trailing text, invalid base64, and empty DER.
- Decoded private keys and assembled JWTs/access tokens are stored in `Zeroizing<Vec<u8>>` / `Zeroizing<String>` so memory is wiped on drop.
- `Debug` redacts `ApnsToken`, `LiveActivityToken`, `FcmToken`, `ApnsCredentials`, `FcmServiceAccount`, `CachedToken`, `HttpRequest` (`authorization` header and body contents), and `HttpResponse` (body contents).
- `token_uri` and `send_url` require `https://`, permitting plain `http://` only for loopback hosts (`127.0.0.1`, `[::1]`, `localhost`), and reject queries, fragments, credentials, whitespace, and control bytes.
- `CredentialError::InvalidJson` reports only `serde_json`'s error category, line, and column so private key material in malformed JSON is never echoed.

## Limits

| Constant | Value | Purpose |
| --- | --- | --- |
| `APNS_TOKEN_LEN` | `64` | Exact lowercase hex length for APNs device tokens |
| `MIN_LIVE_ACTIVITY_TOKEN_LEN` .. `MAX_LIVE_ACTIVITY_TOKEN_LEN` | `64..=1024` (even) | Bounds for live-activity push tokens |
| `MIN_FCM_TOKEN_LEN` .. `MAX_FCM_TOKEN_LEN` | `32..=4096` | Safe ASCII bounds for FCM registration tokens |
| `ALERT_BODY_LIMIT_UTF16` | `240` | Maximum alert body in `UTF-16` code units |
| `APNS_JWT_RENEWAL_SECS` | `3000` (50 min) | APNs provider JWT rotation interval |
| `FCM_TOKEN_RENEW_BEFORE_EXPIRY_SECS` | `300` (5 min) | FCM OAuth2 access-token refresh lead time |

## Where Guarantees Stop Holding

- **Cryptographic correctness:** `opensecond-push` delegates `ES256`/`RS256` signing to the caller's `JwtSigner`. Invalid signatures or wrong key types are the signer's responsibility.
- **Transport security:** `PushHttpTransport` implementations must negotiate TLS (and HTTP/2 for APNs) and must not follow cross-origin redirects carrying bearer headers.
- **Error-body truncation:** unexpected non-JSON error snippets in `Delivery::Failed` are truncated to 300 characters, so callers should still treat failure strings as untrusted remote input.
