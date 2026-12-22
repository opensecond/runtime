//! # `opensecond-screen`
//!
//! **Zero-I/O live-screen session management and `Selkies` signaling policy**: strict local-only
//! display sidecar binding validation, ephemeral single-use viewer tokens with constant-time
//! `HMAC-SHA256` verification, a deterministic single-controller session state machine with
//! immediate human-owner preemption, and bounded `WebRTC` signaling contracts.
//!
//! Video encoding and media transport are handled outside this crate by `Selkies`. All evaluation
//! is pure, deterministic, and parameterized by explicit `now: u64` Unix-second timestamps: no
//! sockets, no ambient clock, no RNG, no global state, and no sibling crate coupling.
//!
//! ## Reading Order
//!
//! 1. [`error`] — `#[non_exhaustive]` error enums across identifiers, endpoints, tokens, signals,
//!    and sessions.
//! 2. [`types`] — validated ASCII identifiers, [`Principal`], [`AccessMode`], and constant-time
//!    [`TokenMac`].
//! 3. [`endpoint`] — strict loopback TCP / internal Unix socket binding policy rejecting wildcard
//!    binds, privileged ports, path traversal, and static `Basic` auth.
//! 4. [`token`] — short-lived scoped viewer grants, pure RFC 2104 `HMAC-SHA256`, pluggable
//!    [`TokenVerifier`], and bounded fail-closed replay/revocation tracking.
//! 5. [`signal`] — typed, bounded `Selkies` signaling messages and sequencing envelopes.
//! 6. [`session`] — deterministic [`ScreenSessionMachine`] emitting pure [`ScreenCommand`]
//!    effects (including [`ScreenCommand::ReportActiveViewers`] for composing with a VM sleep
//!    controller's 2-minute idle-display timer).
//!
//! ```
//! use opensecond_screen::{
//!     AccessMode, DisplayEndpointConfig, ExpectedTokenScope, HmacSha256Auth, HumanId, Principal,
//!     ScreenCommand, ScreenSessionConfig, ScreenSessionMachine, SessionId, SigningKey, TokenId,
//!     TokenPolicy, TokenRegistry, ViewerId, ViewerTokenClaims, VmId,
//! };
//!
//! let endpoint = DisplayEndpointConfig::loopback_tcp(8080);
//! endpoint.validate()?;
//!
//! let key = SigningKey::new([0x11u8; 32])?;
//! let auth = HmacSha256Auth::new(key);
//! let policy = TokenPolicy::default();
//! let mut registry = TokenRegistry::new(policy)?;
//!
//! let vm_id = VmId::new("vm-cloud-01")?;
//! let session_id = SessionId::new("sess-01")?;
//! let owner = HumanId::new("owner")?;
//!
//! let token = auth.issue(
//!     ViewerTokenClaims {
//!         token_id: TokenId::new("tok-01")?,
//!         vm_id: vm_id.clone(),
//!         session_id: session_id.clone(),
//!         viewer_id: ViewerId::new("owner-browser")?,
//!         principal: Principal::Human(owner.clone()),
//!         mode: AccessMode::Interactive,
//!         issued_at: 1_000,
//!         expires_at: 1_060,
//!     },
//!     &policy,
//! )?;
//! let lease = registry.redeem(
//!     &token,
//!     &ExpectedTokenScope {
//!         vm_id: vm_id.clone(),
//!         session_id: session_id.clone(),
//!         required_mode: AccessMode::ViewOnly,
//!         expected_viewer_id: None,
//!     },
//!     &auth,
//!     1_005,
//! )?;
//!
//! let mut session = ScreenSessionMachine::new(ScreenSessionConfig::new(
//!     vm_id,
//!     session_id,
//!     owner,
//!     endpoint,
//! ))?;
//! let cmds = session.attach_viewer(lease, 1_005)?;
//! assert!(matches!(cmds[0], ScreenCommand::StartSidecar { .. }));
//! assert_eq!(cmds[1], ScreenCommand::ReportActiveViewers(1));
//! # Ok::<(), opensecond_screen::ScreenError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod endpoint;
pub mod error;
pub mod session;
pub mod signal;
pub mod token;
pub mod types;

pub use endpoint::{
    ALLOWED_UNIX_SOCKET_PREFIXES, DEFAULT_DISPLAY_HEIGHT, DEFAULT_DISPLAY_MAX_FPS,
    DEFAULT_DISPLAY_WIDTH, DisplayEndpointConfig, MAX_DISPLAY_FPS, MAX_DISPLAY_HEIGHT,
    MAX_DISPLAY_WIDTH, MAX_SOCKET_PATH_LEN, MIN_DISPLAY_FPS, MIN_DISPLAY_HEIGHT, MIN_DISPLAY_WIDTH,
    MIN_UNPRIVILEGED_PORT, SidecarAuthMode, SidecarBind, UNIX_SOCKET_SUFFIX,
    reject_static_basic_auth,
};
pub use error::{EndpointError, IdError, ScreenError, SessionError, SignalError, TokenError};
pub use session::{
    AttachedViewer, ControlRevokeReason, DEFAULT_MAX_CONCURRENT_VIEWERS,
    MAX_CONCURRENT_VIEWERS_CEILING, ScreenCommand, ScreenSessionConfig, ScreenSessionMachine,
    SidecarState,
};
pub use signal::{
    ControlNoticeKind, ControlNoticePayload, HeartbeatPayload, IceCandidatePayload,
    MAX_BITRATE_KBPS, MAX_HEARTBEAT_RTT_MS, MAX_ICE_CANDIDATE_BYTES, MAX_KEYFRAME_INTERVAL_SECS,
    MAX_NOTICE_REASON_BYTES, MAX_QUALITY_FPS, MAX_SCALE_FACTOR_PCT, MAX_SDP_BYTES,
    MAX_SDP_MID_BYTES, MAX_SDP_MLINE_INDEX, MAX_SIGNAL_ENVELOPE_BYTES, MAX_VIEWPORT_HEIGHT,
    MAX_VIEWPORT_WIDTH, MIN_BITRATE_KBPS, MIN_KEYFRAME_INTERVAL_SECS, MIN_QUALITY_FPS,
    MIN_SCALE_FACTOR_PCT, MIN_VIEWPORT_HEIGHT, MIN_VIEWPORT_WIDTH, QualityProfilePayload,
    SdpPayload, SignalEnvelope, SignalMessage, VideoCodec, ViewportResizePayload,
};
pub use token::{
    ABSOLUTE_MAX_VIEWER_TOKEN_TTL_SECS, DEFAULT_MAX_REPLAY_ENTRIES, DEFAULT_MAX_REVOKED_ENTRIES,
    DEFAULT_MAX_VIEWER_TOKEN_TTL_SECS, ExpectedTokenScope, HmacSha256Auth, KeyRingVerifier,
    MIN_SIGNING_KEY_BYTES, MIN_VIEWER_TOKEN_TTL_SECS, PruneStats, SignedViewerToken, SigningKey,
    TOKEN_DOMAIN_TAG, TokenPolicy, TokenRegistry, TokenVerifier, ViewerLease, ViewerTokenClaims,
    hmac_sha256,
};
pub use types::{
    AccessMode, AgentId, HumanId, ID_MAX_LEN, Principal, SessionId, TOKEN_MAC_LEN, TokenId,
    TokenMac, ViewerId, VmId,
};
