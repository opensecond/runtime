# ADR-0001: Zero-I/O Push Delivery with Pluggable Signer & Transport

## Status

Accepted

## Context

Mobile push delivery spans two distinct protocols — APNs HTTP/2 with `ES256` provider JWTs and FCM HTTP v1 with `RS256` JWT-bearer OAuth2 exchange — plus strict credential parsing, token validation, secret redaction, and `Gone` vs. `Failed` response classification. Coupling these rules to a specific async runtime (`tokio`), HTTP client (`reqwest`), or crypto backend (`ring`) prevents reuse across different runtime hosts, makes golden-vector testing slow, and introduces heavy transitive build dependencies.

## Decision

1. **Zero-I/O, zero-clock, framework-free core.** Depend only on `data-encoding`, `form_urlencoded`, `serde`, `serde_json`, `thiserror`, and `zeroize`. Every time-sensitive API accepts explicit `now_unix_secs: u64`.
2. **Pluggable `JwtSigner` trait.** Keep `ES256` and `RS256` signing behind a synchronous two-method trait returning raw signature bytes so hosts can plug in `ring`, RustCrypto (`p256`/`rsa`), OpenSSL, or a KMS/HSM without changing protocol logic.
3. **Pluggable `PushHttpTransport` trait.** Mirror `opensecond-provisioner`'s HTTP seam (`async fn send(&self, HttpRequest) -> Result<HttpResponse, TransportError>`) with redacted `Debug` on both `HttpRequest` and `HttpResponse`, plus a built-in `MockTransport` and `block_on` helper for deterministic tests.
4. **Strict token and credential validation at construction.** `ApnsToken` enforces 64 lowercase hex digits, `FcmToken` enforces bounded safe ASCII characters, and `parse_pkcs8_pem` enforces a single well-formed PKCS #8 PEM block decoded into `Zeroizing<Vec<u8>>`.
5. **Conservative `Delivery::Gone` classification.** Only definitive permanent-token errors delete a device registration; generic or malformed-payload `INVALID_ARGUMENT` errors remain `Delivery::Failed` to avoid dropping valid devices.

## Rejected Alternatives

- **Embedding `ring` and `reqwest` directly:** violates the workspace's lightweight zero-I/O crate policy, blocks alternative TLS/HSM backends, and pulls an async runtime into unit tests.
- **Accepting arbitrary unvalidated strings for tokens and PEMs:** allows header injection (`CR`/`LF`), oversized payloads, silent case mismatches, and leaking malformed secrets into logs.
- **Using an ambient clock (`SystemTime::now()`):** makes 50-minute JWT rotation, 5-minute OAuth2 refresh margins, and clock-rollback handling non-deterministic to test.

## Consequences

- Hosts must implement small adapter shims for `JwtSigner` and `PushHttpTransport` (ensuring HTTP/2 + TLS for APNs and disabling cross-host redirects).
- Every request header, JSON payload, token-cache transition, redaction invariant, and error classifier is verified deterministically with zero network calls or flakiness.
