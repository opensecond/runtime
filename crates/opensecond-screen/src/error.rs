//! Typed error enums for `opensecond-screen`.
//!
//! Every enum is `#[non_exhaustive]` so downstream callers can handle failures explicitly while
//! allowing future variants without breaking matches.

use thiserror::Error;

use crate::types::{AccessMode, Principal, TokenId, ViewerId};

/// Validation failure while parsing an identifier or MAC digest.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum IdError {
    /// Identifier string was empty.
    #[error("identifier must not be empty")]
    Empty,
    /// Identifier exceeded [`crate::types::ID_MAX_LEN`] bytes.
    #[error("identifier length {found} exceeds maximum {max} bytes")]
    TooLong {
        /// Maximum allowed byte length.
        max: usize,
        /// Actual byte length.
        found: usize,
    },
    /// Identifier contained the `..` traversal sequence.
    #[error("identifier must not contain '..'")]
    TraversalForbidden,
    /// Identifier contained an ASCII or Unicode control character.
    #[error("identifier contains control character U+{codepoint:04X} at byte {position}")]
    ControlCharacter {
        /// Unicode scalar code point.
        codepoint: u32,
        /// Byte offset within the identifier string.
        position: usize,
    },
    /// First character was not ASCII alphanumeric.
    #[error("identifier must start with an ASCII letter or digit, found {ch:?}")]
    LeadingCharacter {
        /// Leading character found.
        ch: char,
    },
    /// Subsequent character was outside `[A-Za-z0-9._:/-]`.
    #[error("identifier contains disallowed character {ch:?} at byte {position}")]
    InvalidCharacter {
        /// Disallowed character found.
        ch: char,
        /// Byte offset within the identifier string.
        position: usize,
    },
    /// Hex-encoded MAC tag failed strict 64-character lowercase hex validation.
    #[error("invalid MAC hex encoding: {reason}")]
    InvalidMacHex {
        /// Description of the decoding failure.
        reason: &'static str,
    },
}

/// Validation failure for display sidecar endpoints and binding policy.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum EndpointError {
    /// TCP bind host was not a strict loopback literal (`127.0.0.1`, `::1`, or `localhost`).
    #[error("display sidecar host {host:?} is not a strict loopback literal")]
    NonLoopbackHost {
        /// Rejected host literal.
        host: String,
    },
    /// TCP bind port was in the privileged range (`< 1024`).
    #[error("display sidecar port {port} is privileged (minimum {min_port})")]
    PrivilegedPort {
        /// Rejected port.
        port: u16,
        /// Minimum allowed port.
        min_port: u16,
    },
    /// Unix socket path violated prefix, suffix, character-set, or traversal policy.
    #[error("unsafe Unix socket path: {reason}")]
    UnsafeUnixSocketPath {
        /// Reason the socket path was rejected.
        reason: &'static str,
    },
    /// Static `Basic` authentication or embedded URI credentials were supplied.
    #[error("static Basic auth and embedded credentials are forbidden for display sidecars")]
    StaticBasicAuthForbidden,
    /// Display framebuffer dimensions fell outside supported bounds.
    #[error("invalid display geometry: {reason}")]
    InvalidGeometry {
        /// Reason the geometry was rejected.
        reason: &'static str,
    },
    /// Maximum frame rate fell outside `1..=60`.
    #[error("invalid display frame rate {fps} fps (expected {min}..={max})")]
    InvalidFrameRate {
        /// Rejected frame rate.
        fps: u8,
        /// Minimum allowed frame rate.
        min: u8,
        /// Maximum allowed frame rate.
        max: u8,
    },
    /// Raw bind string could not be parsed safely.
    #[error("invalid bind string: {reason}")]
    InvalidBindString {
        /// Reason parsing failed.
        reason: &'static str,
    },
}

/// Validation, authentication, or replay-protection failure for viewer tokens.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum TokenError {
    /// `expires_at` was not strictly greater than `issued_at`.
    #[error("invalid token lifetime: issued_at={issued_at}, expires_at={expires_at}")]
    InvalidLifetime {
        /// Issuance timestamp (Unix seconds).
        issued_at: u64,
        /// Expiration timestamp (Unix seconds).
        expires_at: u64,
    },
    /// Token lifetime was shorter than the configured minimum TTL.
    #[error("token TTL {ttl_secs}s is below minimum {min_ttl_secs}s")]
    TtlTooShort {
        /// Requested TTL in seconds.
        ttl_secs: u64,
        /// Policy minimum TTL in seconds.
        min_ttl_secs: u64,
    },
    /// Token lifetime exceeded the configured maximum TTL.
    #[error("token TTL {ttl_secs}s exceeds maximum {max_ttl_secs}s")]
    TtlTooLong {
        /// Requested TTL in seconds.
        ttl_secs: u64,
        /// Policy maximum TTL in seconds.
        max_ttl_secs: u64,
    },
    /// Signing key or keyring was empty.
    #[error("signing secret or keyring must not be empty")]
    EmptySecret,
    /// Signing key was shorter than the minimum required length.
    #[error("signing key length {found} bytes is below minimum {min} bytes")]
    WeakKey {
        /// Actual key byte length.
        found: usize,
        /// Minimum required key byte length.
        min: usize,
    },
    /// Current timestamp preceded the token's `issued_at` timestamp.
    #[error("token is not yet valid: issued_at={issued_at}, now={now}")]
    NotYetValid {
        /// Issuance timestamp (Unix seconds).
        issued_at: u64,
        /// Evaluation timestamp (Unix seconds).
        now: u64,
    },
    /// Current timestamp reached or passed the token's `expires_at` timestamp.
    #[error("token expired: expires_at={expires_at}, now={now}")]
    Expired {
        /// Expiration timestamp (Unix seconds).
        expires_at: u64,
        /// Evaluation timestamp (Unix seconds).
        now: u64,
    },
    /// Token identifier was already redeemed once.
    #[error("token {token_id} has already been redeemed")]
    Replayed {
        /// Replayed token identifier.
        token_id: TokenId,
    },
    /// Token identifier was explicitly revoked.
    #[error("token {token_id} has been revoked")]
    Revoked {
        /// Revoked token identifier.
        token_id: TokenId,
    },
    /// Token scope did not satisfy the expected VM, session, viewer, or access mode.
    #[error("token scope mismatch on {field}: expected {expected}, found {found}")]
    ScopeMismatch {
        /// Scope field name.
        field: &'static str,
        /// Expected scope value.
        expected: String,
        /// Scope value carried by the token.
        found: String,
    },
    /// Constant-time MAC verification failed.
    #[error("invalid viewer token signature")]
    InvalidSignature,
    /// Bounded replay or revocation registry reached capacity without reclaimable entries.
    #[error("token registry capacity exceeded (max {max_entries} live entries)")]
    RegistryCapacityExceeded {
        /// Configured maximum number of live entries.
        max_entries: usize,
    },
    /// Caller supplied a timestamp earlier than the registry's last observed timestamp.
    #[error("clock regression in token registry: last_seen={last_seen}, now={now}")]
    ClockRegression {
        /// Previous monotonic timestamp observed.
        last_seen: u64,
        /// Regressed timestamp supplied.
        now: u64,
    },
    /// Token policy parameters were inconsistent or out of allowed bounds.
    #[error("invalid token policy: {reason}")]
    InvalidPolicy {
        /// Reason policy validation failed.
        reason: &'static str,
    },
}

/// Validation failure for `Selkies` signaling payloads and envelopes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SignalError {
    /// Serialized envelope or payload field exceeded its byte limit.
    #[error("{kind} payload size {found_bytes} bytes exceeds maximum {max_bytes} bytes")]
    PayloadTooLarge {
        /// Name of the oversized payload or field.
        kind: &'static str,
        /// Maximum allowed byte length.
        max_bytes: usize,
        /// Actual byte length.
        found_bytes: usize,
    },
    /// Required text field was empty.
    #[error("signaling field {field} must not be empty")]
    EmptyField {
        /// Field name.
        field: &'static str,
    },
    /// Control character appeared where forbidden (for example CRLF in ICE candidates).
    #[error("control character is forbidden in signaling field {field}")]
    ControlCharacterForbidden {
        /// Field name.
        field: &'static str,
    },
    /// Session description payload violated format or size checks.
    #[error("invalid SDP payload: {reason}")]
    InvalidSdp {
        /// Reason SDP validation failed.
        reason: &'static str,
    },
    /// ICE candidate payload violated prefix, field, or bounds checks.
    #[error("invalid ICE candidate: {reason}")]
    InvalidIceCandidate {
        /// Reason candidate validation failed.
        reason: &'static str,
    },
    /// Viewport resize dimensions or scale factor fell outside allowed bounds.
    #[error("invalid viewport resize: {reason}")]
    InvalidViewport {
        /// Reason viewport validation failed.
        reason: &'static str,
    },
    /// Encoding quality profile parameters fell outside allowed bounds.
    #[error("invalid quality profile: {reason}")]
    InvalidQualityProfile {
        /// Reason quality profile validation failed.
        reason: &'static str,
    },
    /// Heartbeat payload failed validation.
    #[error("invalid heartbeat: {reason}")]
    InvalidHeartbeat {
        /// Reason heartbeat validation failed.
        reason: &'static str,
    },
    /// Envelope sequence number was not strictly greater than the previous sequence number.
    #[error("signal sequence regression: last_seq={last_seq}, got_seq={got_seq}")]
    SequenceRegression {
        /// Last accepted sequence number.
        last_seq: u64,
        /// Rejected sequence number.
        got_seq: u64,
    },
    /// Envelope timestamp regressed below the last accepted timestamp.
    #[error("signal clock regression: last_ts={last_ts}, got_ts={got_ts}")]
    ClockRegression {
        /// Last accepted timestamp (Unix seconds).
        last_ts: u64,
        /// Rejected timestamp (Unix seconds).
        got_ts: u64,
    },
    /// Viewer access mode is not permitted to send the requested signaling message.
    #[error("access mode {mode} cannot send {message_kind} signaling message")]
    ModeForbidden {
        /// Viewer's granted access mode.
        mode: AccessMode,
        /// Disallowed signaling message kind.
        message_kind: &'static str,
    },
}

/// Transition failure in [`crate::session::ScreenSessionMachine`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SessionError {
    /// Session configuration was invalid.
    #[error("invalid session configuration: {reason}")]
    InvalidConfig {
        /// Reason configuration validation failed.
        reason: &'static str,
    },
    /// Underlying display endpoint failed validation.
    #[error(transparent)]
    Endpoint(#[from] EndpointError),
    /// Viewer lease or token validation failed.
    #[error(transparent)]
    Token(#[from] TokenError),
    /// Signaling payload failed validation.
    #[error(transparent)]
    Signal(#[from] SignalError),
    /// Session already has `max_concurrent_viewers` attached.
    #[error("session has reached maximum concurrent viewers ({max})")]
    MaxViewersReached {
        /// Configured concurrency limit.
        max: usize,
    },
    /// A viewer with the same [`ViewerId`] is already attached.
    #[error("viewer {viewer_id} is already attached")]
    ViewerAlreadyAttached {
        /// Duplicate viewer identifier.
        viewer_id: ViewerId,
    },
    /// Referenced viewer is not currently attached to this session.
    #[error("viewer {viewer_id} is not attached")]
    ViewerNotAttached {
        /// Missing viewer identifier.
        viewer_id: ViewerId,
    },
    /// Operation required the session's configured human owner.
    #[error("operation requires session owner {expected}, found {found}")]
    OwnerMismatch {
        /// Configured human owner principal.
        expected: Principal,
        /// Caller principal.
        found: Principal,
    },
    /// Viewer attempted interactive input control or mutation with `view_only` access.
    #[error("viewer {viewer_id} requires interactive access mode")]
    InteractiveModeRequired {
        /// View-only viewer identifier.
        viewer_id: ViewerId,
    },
    /// A non-owner attempted to displace the human owner from active input control.
    #[error("input control is currently held by owner {owner}")]
    ControlHeldByOwner {
        /// Human owner holding input control.
        owner: Principal,
    },
    /// Another viewer already holds active input control.
    #[error("input control is currently held by viewer {holder}")]
    ControlHeldByOther {
        /// Current controller viewer identifier.
        holder: ViewerId,
    },
    /// Viewer attempted a controller-only operation without holding active input control.
    #[error("viewer {viewer_id} does not hold active input control")]
    NotController {
        /// Non-controller viewer identifier.
        viewer_id: ViewerId,
    },
    /// Control handoff target or parameters were invalid.
    #[error("invalid control handoff: {reason}")]
    InvalidHandoff {
        /// Reason the handoff was rejected.
        reason: &'static str,
    },
    /// Session has been closed and accepts no further viewer or signaling transitions.
    #[error("screen session is closed")]
    SessionClosed,
    /// Caller supplied a timestamp earlier than the session's last observed timestamp.
    #[error("clock regression in screen session: last_now={last_now}, now={now}")]
    ClockRegression {
        /// Previous monotonic timestamp observed.
        last_now: u64,
        /// Regressed timestamp supplied.
        now: u64,
    },
}

/// Top-level error wrapper across all `opensecond-screen` modules.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ScreenError {
    /// Identifier or MAC parsing failure.
    #[error(transparent)]
    Id(#[from] IdError),
    /// Display endpoint policy failure.
    #[error(transparent)]
    Endpoint(#[from] EndpointError),
    /// Ephemeral viewer token or registry failure.
    #[error(transparent)]
    Token(#[from] TokenError),
    /// Signaling contract validation failure.
    #[error(transparent)]
    Signal(#[from] SignalError),
    /// Live-screen session state-machine failure.
    #[error(transparent)]
    Session(#[from] SessionError),
}
