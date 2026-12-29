//! # `opensecond-push`
//!
//! **Zero-I/O mobile push delivery primitives** for Apple Push Notification service (`APNs`)
//! alerts and live activities, plus Firebase Cloud Messaging (`FCM`) HTTP v1 delivery.
//!
//! This crate opens no sockets, reads no environment or files, links no cryptographic backend or
//! async runtime, and never calls an ambient clock. Callers supply:
//!
//! - a [`JwtSigner`] implementation for `ES256` (`APNs`) and `RS256` (`FCM`),
//! - a [`PushHttpTransport`] implementation (`HTTP/2` over TLS for `APNs`, HTTPS for `FCM`), and
//! - explicit `now_unix_secs: u64` timestamps.
//!
//! ## Reading Order
//!
//! 1. [`error`] — `#[non_exhaustive]` typed error enums across tokens, credentials, signing,
//!    transport, and protocol handling.
//! 2. [`types`] — [`ApnsEnv`], validated redacted tokens ([`ApnsToken`], [`LiveActivityToken`],
//!    [`FcmToken`]), [`ApnsDevice`], [`Alert`], [`LiveActivityPayload`], and [`Delivery`].
//! 3. [`keys`] — strict PKCS #8 PEM decoding into zeroized DER bytes for [`ApnsCredentials`] and
//!    [`FcmServiceAccount`], with redacted `Debug`.
//! 4. [`jwt`] — pluggable [`JwtSigner`], unpadded base64url `JWS` signing-input assembly, and
//!    explicit-timestamp [`CachedToken`] expiry/refresh tracking.
//! 5. [`http`] — [`PushHttpTransport`], redacted [`HttpRequest`] / [`HttpResponse`],
//!    [`MockTransport`], and [`block_on`].
//! 6. [`apns`] — `APNs` alert and live-activity request builders, Apple reason-code
//!    classification, and [`ApnsClient`].
//! 7. [`fcm`] — `FCM` `OAuth2` `JWT`-bearer request/response codecs, `FCM` v1 message builder,
//!    Google error classification, and [`FcmClient`].
//!
//! ```
//! use opensecond_push::{
//!     Alert, ApnsClient, ApnsCredentials, ApnsDevice, ApnsEnv, ApnsToken, Delivery,
//!     HttpResponse, JwtSigner, MockTransport, SigningError, block_on,
//! };
//!
//! struct StubSigner;
//! impl JwtSigner for StubSigner {
//!     fn sign_es256(&self, _der: &[u8], _input: &[u8]) -> Result<Vec<u8>, SigningError> {
//!         Ok(vec![0x11; 64])
//!     }
//!     fn sign_rs256(&self, _der: &[u8], _input: &[u8]) -> Result<Vec<u8>, SigningError> {
//!         Ok(vec![0x22; 256])
//!     }
//! }
//!
//! let creds = ApnsCredentials::from_der("TEAM123456", "KEY1234567", "com.example.app", vec![1, 2, 3])?;
//! let transport = MockTransport::from_responses([HttpResponse::new(200, "")]);
//! let client = ApnsClient::new(creds, transport, StubSigner);
//! let device = ApnsDevice::new(ApnsToken::parse(&"a".repeat(64))?, ApnsEnv::Production);
//! let alert = Alert::new("Build finished", "All checks passed.").with_thread_id("ci-42");
//!
//! let outcome = block_on(client.send_alert(&device, &alert, 1_700_000_000))?;
//! assert_eq!(outcome, Delivery::Delivered);
//! # Ok::<(), opensecond_push::PushError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod apns;
pub mod error;
pub mod fcm;
pub mod http;
pub mod jwt;
pub mod keys;
pub mod types;

pub use apns::{
    APNS_PRODUCTION_HOST, APNS_SANDBOX_HOST, ApnsClient, apns_host, build_alert_payload,
    build_alert_request, build_live_activity_payload, build_live_activity_request,
    build_live_activity_request_for_token, classify_apns_response, is_expired_provider_token,
};
pub use error::{CredentialError, PushError, SigningError, TokenError, TransportError};
pub use fcm::{
    DEFAULT_FCM_SEND_BASE, FcmClient, FcmEndpoints, build_message_payload, build_message_request,
    build_token_exchange_request, classify_fcm_response, parse_token_exchange_response,
};
pub use http::{HttpMethod, HttpRequest, HttpResponse, MockTransport, PushHttpTransport, block_on};
pub use jwt::{
    APNS_JWT_MAX_AGE_SECS, APNS_JWT_RENEW_BEFORE_EXPIRY_SECS, APNS_JWT_RENEWAL_SECS, CachedToken,
    FCM_ASSERTION_LIFETIME_SECS, FCM_DEFAULT_TOKEN_LIFETIME_SECS, FCM_MESSAGING_SCOPE,
    FCM_TOKEN_RENEW_BEFORE_EXPIRY_SECS, JWT_BEARER_GRANT_TYPE, JwtSigner, assemble_jwt,
    base64url_encode, build_apns_jwt_input, build_fcm_jwt_input, encode_jwt_signing_input,
};
pub use keys::{
    ApnsCredentials, DEFAULT_FCM_TOKEN_URI, FcmServiceAccount, LIVE_ACTIVITY_TOPIC_SUFFIX,
    PEM_PRIVATE_KEY_BEGIN, PEM_PRIVATE_KEY_END, parse_pkcs8_pem,
};
pub use types::{
    ALERT_BODY_LIMIT_UTF16, APNS_TOKEN_LEN, Alert, ApnsDevice, ApnsEnv, ApnsToken, Delivery,
    FcmToken, LIVE_ACTIVITY_END_KEPT_SECS, LIVE_ACTIVITY_STALE_SECS, LiveActivityEvent,
    LiveActivityPayload, LiveActivityToken, MAX_FCM_TOKEN_LEN, MAX_LIVE_ACTIVITY_RELEVANCE,
    MAX_LIVE_ACTIVITY_TOKEN_LEN, MIN_FCM_TOKEN_LEN, MIN_LIVE_ACTIVITY_TOKEN_LEN,
    NotificationPriority,
};
