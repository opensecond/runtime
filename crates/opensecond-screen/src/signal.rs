//! Typed, validated `Selkies` signaling and control contract shared across relay, cloud
//! controller, and viewer clients.
//!
//! Every message enforces strict byte, dimension, frame-rate, bitrate, and character-set bounds
//! before crossing the wire or entering [`crate::session::ScreenSessionMachine`].

use serde::{Deserialize, Serialize};

use crate::endpoint::{
    DisplayEndpointConfig, MAX_DISPLAY_FPS, MAX_DISPLAY_HEIGHT, MAX_DISPLAY_WIDTH, MIN_DISPLAY_FPS,
    MIN_DISPLAY_HEIGHT, MIN_DISPLAY_WIDTH,
};
use crate::error::SignalError;
use crate::types::{AccessMode, Principal, SessionId, ViewerId};

/// Maximum permitted byte length of an `SDP` offer or answer.
pub const MAX_SDP_BYTES: usize = 64 * 1024;
/// Maximum permitted byte length of a single `ICE` candidate string.
pub const MAX_ICE_CANDIDATE_BYTES: usize = 2 * 1024;
/// Maximum permitted byte length of an `sdp_mid` identifier.
pub const MAX_SDP_MID_BYTES: usize = 64;
/// Maximum permitted `sdp_mline_index`.
pub const MAX_SDP_MLINE_INDEX: u16 = 32;
/// Minimum permitted viewport width in pixels.
pub const MIN_VIEWPORT_WIDTH: u16 = MIN_DISPLAY_WIDTH;
/// Maximum permitted viewport width in pixels.
pub const MAX_VIEWPORT_WIDTH: u16 = MAX_DISPLAY_WIDTH;
/// Minimum permitted viewport height in pixels.
pub const MIN_VIEWPORT_HEIGHT: u16 = MIN_DISPLAY_HEIGHT;
/// Maximum permitted viewport height in pixels.
pub const MAX_VIEWPORT_HEIGHT: u16 = MAX_DISPLAY_HEIGHT;
/// Minimum permitted display scale factor percentage (`100` = `1.0x`).
pub const MIN_SCALE_FACTOR_PCT: u16 = 100;
/// Maximum permitted display scale factor percentage (`400` = `4.0x`).
pub const MAX_SCALE_FACTOR_PCT: u16 = 400;
/// Minimum permitted target frame rate (`fps`).
pub const MIN_QUALITY_FPS: u8 = MIN_DISPLAY_FPS;
/// Maximum permitted target frame rate (`fps`).
pub const MAX_QUALITY_FPS: u8 = MAX_DISPLAY_FPS;
/// Minimum permitted encoding bitrate in kilobits per second.
pub const MIN_BITRATE_KBPS: u32 = 128;
/// Maximum permitted encoding bitrate in kilobits per second.
pub const MAX_BITRATE_KBPS: u32 = 50_000;
/// Minimum permitted keyframe interval in seconds.
pub const MIN_KEYFRAME_INTERVAL_SECS: u16 = 1;
/// Maximum permitted keyframe interval in seconds.
pub const MAX_KEYFRAME_INTERVAL_SECS: u16 = 30;
/// Maximum permitted byte length of a [`ControlNoticePayload::reason`] string.
pub const MAX_NOTICE_REASON_BYTES: usize = 256;
/// Maximum permitted reported heartbeat round-trip time in milliseconds.
pub const MAX_HEARTBEAT_RTT_MS: u32 = 60_000;
/// Maximum permitted serialized byte size of a [`SignalEnvelope`].
pub const MAX_SIGNAL_ENVELOPE_BYTES: usize = 72 * 1024;

/// Video codec advertised or requested in a [`QualityProfilePayload`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VideoCodec {
    /// `H.264` (`AVC`).
    H264,
    /// `VP8`.
    Vp8,
    /// `VP9`.
    Vp9,
    /// `AV1`.
    Av1,
}

/// Lifecycle or input-arbitration notice carried in [`ControlNoticePayload`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlNoticeKind {
    /// Single-controller input authority was granted to a viewer.
    ControlGranted,
    /// Input authority was revoked from a viewer.
    ControlRevoked,
    /// Human owner immediately preempted input authority from an agent or other viewer.
    OwnerPreempted,
    /// Active controller voluntarily released input authority.
    ControlReleased,
    /// Viewer is connected in read-only mode.
    ViewOnlyMode,
    /// Local display sidecar is starting.
    SidecarStarting,
    /// Local display sidecar stopped or went to sleep.
    SidecarSleeping,
    /// Session is closing and viewers should disconnect cleanly.
    SessionClosing,
}

/// `WebRTC` `SDP` offer or answer payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdpPayload {
    /// Raw session description starting with `v=0`.
    pub sdp: String,
}

impl SdpPayload {
    /// Validates `SDP` non-emptiness, size bound, `v=0` header, and allowed characters.
    ///
    /// # Errors
    ///
    /// Returns [`SignalError`] if the payload is empty, oversized, lacks `v=0`, or contains
    /// disallowed control characters.
    pub fn validate(&self) -> Result<(), SignalError> {
        if self.sdp.is_empty() {
            return Err(SignalError::EmptyField { field: "sdp" });
        }
        if self.sdp.len() > MAX_SDP_BYTES {
            return Err(SignalError::PayloadTooLarge {
                kind: "sdp",
                max_bytes: MAX_SDP_BYTES,
                found_bytes: self.sdp.len(),
            });
        }
        if !self.sdp.starts_with("v=0") {
            return Err(SignalError::InvalidSdp {
                reason: "SDP payload must begin with 'v=0'",
            });
        }
        if self
            .sdp
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\r' | '\n' | '\t'))
        {
            return Err(SignalError::ControlCharacterForbidden { field: "sdp" });
        }
        Ok(())
    }
}

/// `WebRTC` trickle-`ICE` candidate payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IceCandidatePayload {
    /// Candidate attribute string starting with `candidate:`.
    pub candidate: String,
    /// Optional media stream identifier.
    pub sdp_mid: Option<String>,
    /// Optional zero-based media line index.
    pub sdp_mline_index: Option<u16>,
}

impl IceCandidatePayload {
    /// Validates candidate format, size limits, and rejects control characters (`CRLF` injection).
    ///
    /// # Errors
    ///
    /// Returns [`SignalError`] if any field is empty, oversized, malformed, or contains control
    /// characters.
    pub fn validate(&self) -> Result<(), SignalError> {
        if self.candidate.is_empty() {
            return Err(SignalError::EmptyField { field: "candidate" });
        }
        if self.candidate.len() > MAX_ICE_CANDIDATE_BYTES {
            return Err(SignalError::PayloadTooLarge {
                kind: "ice_candidate",
                max_bytes: MAX_ICE_CANDIDATE_BYTES,
                found_bytes: self.candidate.len(),
            });
        }
        if self.candidate.chars().any(char::is_control) {
            return Err(SignalError::ControlCharacterForbidden { field: "candidate" });
        }
        if !self.candidate.starts_with("candidate:") {
            return Err(SignalError::InvalidIceCandidate {
                reason: "candidate must begin with 'candidate:'",
            });
        }
        if let Some(ref mid) = self.sdp_mid {
            if mid.is_empty() {
                return Err(SignalError::EmptyField { field: "sdp_mid" });
            }
            if mid.len() > MAX_SDP_MID_BYTES {
                return Err(SignalError::PayloadTooLarge {
                    kind: "sdp_mid",
                    max_bytes: MAX_SDP_MID_BYTES,
                    found_bytes: mid.len(),
                });
            }
            if mid.chars().any(char::is_control) {
                return Err(SignalError::ControlCharacterForbidden { field: "sdp_mid" });
            }
        }
        if let Some(mline) = self.sdp_mline_index
            && mline > MAX_SDP_MLINE_INDEX
        {
            return Err(SignalError::InvalidIceCandidate {
                reason: "sdp_mline_index must be at most 32",
            });
        }
        Ok(())
    }
}

/// Requested virtual framebuffer resize parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ViewportResizePayload {
    /// Target width in pixels (`640..=3840`).
    pub width: u16,
    /// Target height in pixels (`480..=2160`).
    pub height: u16,
    /// Display scale factor percentage (`100..=400`).
    pub scale_factor_pct: u16,
}

impl ViewportResizePayload {
    /// Validates framebuffer dimensions and scale factor bounds.
    ///
    /// # Errors
    ///
    /// Returns [`SignalError::InvalidViewport`] if any dimension or scale factor is out of range.
    pub const fn validate(&self) -> Result<(), SignalError> {
        if self.width < MIN_VIEWPORT_WIDTH || self.width > MAX_VIEWPORT_WIDTH {
            return Err(SignalError::InvalidViewport {
                reason: "width must be between 640 and 3840 pixels",
            });
        }
        if self.height < MIN_VIEWPORT_HEIGHT || self.height > MAX_VIEWPORT_HEIGHT {
            return Err(SignalError::InvalidViewport {
                reason: "height must be between 480 and 2160 pixels",
            });
        }
        if self.scale_factor_pct < MIN_SCALE_FACTOR_PCT
            || self.scale_factor_pct > MAX_SCALE_FACTOR_PCT
        {
            return Err(SignalError::InvalidViewport {
                reason: "scale_factor_pct must be between 100 and 400",
            });
        }
        Ok(())
    }
}

/// Requested video encoding profile (enforced by the `Selkies` sidecar outside this crate).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct QualityProfilePayload {
    /// Preferred video codec.
    pub codec: VideoCodec,
    /// Maximum encoded frames per second (`1..=60`).
    pub max_fps: u8,
    /// Floor bitrate in kilobits per second (`128..=50_000`).
    pub min_bitrate_kbps: u32,
    /// Ceiling bitrate in kilobits per second (`min_bitrate_kbps..=50_000`).
    pub max_bitrate_kbps: u32,
    /// Keyframe interval in seconds (`1..=30`).
    pub keyframe_interval_secs: u16,
}

impl QualityProfilePayload {
    /// Preset balancing clarity and bandwidth (`H.264`, 30 fps, 1.5–6 Mbps).
    pub const fn balanced() -> Self {
        Self {
            codec: VideoCodec::H264,
            max_fps: 30,
            min_bitrate_kbps: 1_500,
            max_bitrate_kbps: 6_000,
            keyframe_interval_secs: 2,
        }
    }

    /// Preset for constrained links (`VP8`, 15 fps, 256–1.5 Mbps).
    pub const fn low_bandwidth() -> Self {
        Self {
            codec: VideoCodec::Vp8,
            max_fps: 15,
            min_bitrate_kbps: 256,
            max_bitrate_kbps: 1_500,
            keyframe_interval_secs: 4,
        }
    }

    /// Preset for crisp desktop text (`VP9`, 60 fps, 3–16 Mbps).
    pub const fn high_clarity() -> Self {
        Self {
            codec: VideoCodec::Vp9,
            max_fps: 60,
            min_bitrate_kbps: 3_000,
            max_bitrate_kbps: 16_000,
            keyframe_interval_secs: 2,
        }
    }

    /// Validates codec frame-rate, bitrate ordering/range, and keyframe interval bounds.
    ///
    /// # Errors
    ///
    /// Returns [`SignalError::InvalidQualityProfile`] if any parameter is out of bounds.
    pub const fn validate(&self) -> Result<(), SignalError> {
        if self.max_fps < MIN_QUALITY_FPS || self.max_fps > MAX_QUALITY_FPS {
            return Err(SignalError::InvalidQualityProfile {
                reason: "max_fps must be between 1 and 60",
            });
        }
        if self.min_bitrate_kbps < MIN_BITRATE_KBPS || self.min_bitrate_kbps > MAX_BITRATE_KBPS {
            return Err(SignalError::InvalidQualityProfile {
                reason: "min_bitrate_kbps must be between 128 and 50000",
            });
        }
        if self.max_bitrate_kbps < MIN_BITRATE_KBPS || self.max_bitrate_kbps > MAX_BITRATE_KBPS {
            return Err(SignalError::InvalidQualityProfile {
                reason: "max_bitrate_kbps must be between 128 and 50000",
            });
        }
        if self.min_bitrate_kbps > self.max_bitrate_kbps {
            return Err(SignalError::InvalidQualityProfile {
                reason: "min_bitrate_kbps must not exceed max_bitrate_kbps",
            });
        }
        if self.keyframe_interval_secs < MIN_KEYFRAME_INTERVAL_SECS
            || self.keyframe_interval_secs > MAX_KEYFRAME_INTERVAL_SECS
        {
            return Err(SignalError::InvalidQualityProfile {
                reason: "keyframe_interval_secs must be between 1 and 30",
            });
        }
        Ok(())
    }
}

/// Structured session control or arbitration notice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlNoticePayload {
    /// Notice classification.
    pub kind: ControlNoticeKind,
    /// Optional viewer ID associated with the notice.
    pub controller: Option<ViewerId>,
    /// Optional principal associated with the notice.
    pub controller_principal: Option<Principal>,
    /// Optional human-readable explanation (non-empty, `<= 256` bytes, no control chars).
    pub reason: Option<String>,
}

impl ControlNoticePayload {
    /// Validates the optional `reason` string if present.
    ///
    /// # Errors
    ///
    /// Returns [`SignalError`] if `reason` is empty, exceeds [`MAX_NOTICE_REASON_BYTES`], or
    /// contains control characters.
    pub fn validate(&self) -> Result<(), SignalError> {
        if let Some(ref reason) = self.reason {
            if reason.is_empty() {
                return Err(SignalError::EmptyField { field: "reason" });
            }
            if reason.len() > MAX_NOTICE_REASON_BYTES {
                return Err(SignalError::PayloadTooLarge {
                    kind: "control_notice.reason",
                    max_bytes: MAX_NOTICE_REASON_BYTES,
                    found_bytes: reason.len(),
                });
            }
            if reason.chars().any(char::is_control) {
                return Err(SignalError::ControlCharacterForbidden { field: "reason" });
            }
        }
        Ok(())
    }
}

/// Liveness heartbeat payload exchanged over the signaling channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HeartbeatPayload {
    /// Sender-reported Unix timestamp in seconds.
    pub client_ts: u64,
    /// Optional measured round-trip latency in milliseconds (`<= 60_000`).
    pub rtt_ms: Option<u32>,
}

impl HeartbeatPayload {
    /// Validates the optional RTT bound.
    ///
    /// # Errors
    ///
    /// Returns [`SignalError::InvalidHeartbeat`] if `rtt_ms` exceeds [`MAX_HEARTBEAT_RTT_MS`].
    pub const fn validate(&self) -> Result<(), SignalError> {
        if let Some(rtt) = self.rtt_ms
            && rtt > MAX_HEARTBEAT_RTT_MS
        {
            return Err(SignalError::InvalidHeartbeat {
                reason: "rtt_ms must not exceed 60000",
            });
        }
        Ok(())
    }
}

/// Typed `Selkies` signaling and control message contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignalMessage {
    /// `WebRTC` `SDP` offer.
    Offer(SdpPayload),
    /// `WebRTC` `SDP` answer.
    Answer(SdpPayload),
    /// Trickle-`ICE` candidate.
    IceCandidate(IceCandidatePayload),
    /// Virtual framebuffer resize request.
    ViewportResize(ViewportResizePayload),
    /// Encoding quality profile request.
    QualityProfile(QualityProfilePayload),
    /// Session or input-control state notice.
    ControlNotice(ControlNoticePayload),
    /// Connection liveness heartbeat.
    Heartbeat(HeartbeatPayload),
}

impl SignalMessage {
    /// Returns the stable snake-case message kind name.
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Offer(_) => "offer",
            Self::Answer(_) => "answer",
            Self::IceCandidate(_) => "ice_candidate",
            Self::ViewportResize(_) => "viewport_resize",
            Self::QualityProfile(_) => "quality_profile",
            Self::ControlNotice(_) => "control_notice",
            Self::Heartbeat(_) => "heartbeat",
        }
    }

    /// Validates payload format and global safety bounds.
    ///
    /// # Errors
    ///
    /// Returns [`SignalError`] if the inner payload violates bounds or formatting rules.
    pub fn validate(&self) -> Result<(), SignalError> {
        match self {
            Self::Offer(p) | Self::Answer(p) => p.validate(),
            Self::IceCandidate(p) => p.validate(),
            Self::ViewportResize(p) => p.validate(),
            Self::QualityProfile(p) => p.validate(),
            Self::ControlNotice(p) => p.validate(),
            Self::Heartbeat(p) => p.validate(),
        }
    }

    /// Validates a viewer-originated signaling message against the viewer's [`AccessMode`] and
    /// the session's [`DisplayEndpointConfig`].
    ///
    /// `ViewOnly` viewers may negotiate media (`Offer`, `Answer`, `IceCandidate`), request a
    /// `QualityProfile` within `endpoint.max_fps`, and send `Heartbeat`, but may never originate
    /// `ViewportResize` or `ControlNotice`.
    ///
    /// # Errors
    ///
    /// Returns [`SignalError`] on invalid payloads, forbidden message kinds for `mode`, or a
    /// `QualityProfile` exceeding `endpoint.max_fps`.
    pub fn validate_for_viewer(
        &self,
        mode: AccessMode,
        endpoint: &DisplayEndpointConfig,
    ) -> Result<(), SignalError> {
        self.validate()?;
        if !mode.allows_input() && matches!(self, Self::ViewportResize(_) | Self::ControlNotice(_))
        {
            return Err(SignalError::ModeForbidden {
                mode,
                message_kind: self.kind_name(),
            });
        }
        if let Self::QualityProfile(profile) = self
            && profile.max_fps > endpoint.max_fps
        {
            return Err(SignalError::InvalidQualityProfile {
                reason: "requested max_fps exceeds display endpoint max_fps",
            });
        }
        Ok(())
    }
}

/// Framed signaling envelope tying a [`SignalMessage`] to a session, viewer, sequence number,
/// and explicit timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalEnvelope {
    /// Target session identifier.
    pub session_id: SessionId,
    /// Originating or target viewer identifier.
    pub viewer_id: ViewerId,
    /// Strictly increasing per-viewer sequence number.
    pub seq: u64,
    /// Sender timestamp (Unix seconds).
    pub sent_at: u64,
    /// Typed signaling payload.
    pub message: SignalMessage,
}

impl SignalEnvelope {
    /// Validates the contained [`SignalMessage`].
    ///
    /// # Errors
    ///
    /// Returns [`SignalError`] if the message payload is invalid.
    pub fn validate(&self) -> Result<(), SignalError> {
        self.message.validate()
    }

    /// Checks strict sequence monotonicity and non-decreasing timestamp ordering.
    ///
    /// # Errors
    ///
    /// Returns [`SignalError::SequenceRegression`] when `self.seq <= last_seq` or
    /// [`SignalError::ClockRegression`] when `self.sent_at < last_ts`.
    pub const fn validate_sequence(
        &self,
        last_seq: Option<u64>,
        last_ts: Option<u64>,
    ) -> Result<(), SignalError> {
        if let Some(prev_seq) = last_seq
            && self.seq <= prev_seq
        {
            return Err(SignalError::SequenceRegression {
                last_seq: prev_seq,
                got_seq: self.seq,
            });
        }
        if let Some(prev_ts) = last_ts
            && self.sent_at < prev_ts
        {
            return Err(SignalError::ClockRegression {
                last_ts: prev_ts,
                got_ts: self.sent_at,
            });
        }
        Ok(())
    }

    /// Enforces [`MAX_SIGNAL_ENVELOPE_BYTES`] on raw serialized wire bytes before parsing.
    ///
    /// # Errors
    ///
    /// Returns [`SignalError::PayloadTooLarge`] when `raw_bytes_len > MAX_SIGNAL_ENVELOPE_BYTES`.
    pub const fn validate_encoded_size(raw_bytes_len: usize) -> Result<(), SignalError> {
        if raw_bytes_len > MAX_SIGNAL_ENVELOPE_BYTES {
            return Err(SignalError::PayloadTooLarge {
                kind: "signal_envelope",
                max_bytes: MAX_SIGNAL_ENVELOPE_BYTES,
                found_bytes: raw_bytes_len,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_all_seven_message_variants_and_round_trips_json() {
        let messages = vec![
            SignalMessage::Offer(SdpPayload {
                sdp: "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\n".to_owned(),
            }),
            SignalMessage::Answer(SdpPayload {
                sdp: "v=0\r\ns=opensecond\r\n".to_owned(),
            }),
            SignalMessage::IceCandidate(IceCandidatePayload {
                candidate: "candidate:1 1 UDP 2122252543 127.0.0.1 5000 typ host".to_owned(),
                sdp_mid: Some("0".to_owned()),
                sdp_mline_index: Some(0),
            }),
            SignalMessage::ViewportResize(ViewportResizePayload {
                width: 1440,
                height: 900,
                scale_factor_pct: 200,
            }),
            SignalMessage::QualityProfile(QualityProfilePayload::balanced()),
            SignalMessage::ControlNotice(ControlNoticePayload {
                kind: ControlNoticeKind::OwnerPreempted,
                controller: Some(ViewerId::new("owner-tab").unwrap()),
                controller_principal: Some(Principal::human("owner").unwrap()),
                reason: Some("owner took control".to_owned()),
            }),
            SignalMessage::Heartbeat(HeartbeatPayload {
                client_ts: 1_700_000_000,
                rtt_ms: Some(42),
            }),
        ];

        for msg in messages {
            msg.validate().unwrap();
            let encoded = serde_json::to_string(&msg).unwrap();
            SignalEnvelope::validate_encoded_size(encoded.len()).unwrap();
            assert_eq!(
                serde_json::from_str::<SignalMessage>(&encoded).unwrap(),
                msg
            );
        }
    }

    #[test]
    fn rejects_invalid_sdp_ice_viewport_quality_and_heartbeat() {
        assert!(matches!(
            SdpPayload {
                sdp: "m=video 9".to_owned()
            }
            .validate(),
            Err(SignalError::InvalidSdp { .. })
        ));
        assert!(matches!(
            SdpPayload {
                sdp: "v=0\x00bad".to_owned()
            }
            .validate(),
            Err(SignalError::ControlCharacterForbidden { field: "sdp" })
        ));
        assert!(matches!(
            IceCandidatePayload {
                candidate: "candidate:1 1 UDP\r\ninjected".to_owned(),
                sdp_mid: None,
                sdp_mline_index: None,
            }
            .validate(),
            Err(SignalError::ControlCharacterForbidden { field: "candidate" })
        ));
        assert!(matches!(
            ViewportResizePayload {
                width: 320,
                height: 900,
                scale_factor_pct: 100,
            }
            .validate(),
            Err(SignalError::InvalidViewport { .. })
        ));
        assert!(matches!(
            QualityProfilePayload {
                codec: VideoCodec::H264,
                max_fps: 30,
                min_bitrate_kbps: 8_000,
                max_bitrate_kbps: 2_000,
                keyframe_interval_secs: 2,
            }
            .validate(),
            Err(SignalError::InvalidQualityProfile { .. })
        ));
        assert!(matches!(
            HeartbeatPayload {
                client_ts: 1_000,
                rtt_ms: Some(60_001),
            }
            .validate(),
            Err(SignalError::InvalidHeartbeat { .. })
        ));
        assert!(matches!(
            SignalEnvelope::validate_encoded_size(MAX_SIGNAL_ENVELOPE_BYTES + 1),
            Err(SignalError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn enforces_viewer_mode_endpoint_fps_and_envelope_ordering() {
        let endpoint = DisplayEndpointConfig::loopback_tcp(8080).with_max_fps(30);
        let resize = SignalMessage::ViewportResize(ViewportResizePayload {
            width: 1280,
            height: 720,
            scale_factor_pct: 100,
        });
        assert_eq!(
            resize.validate_for_viewer(AccessMode::ViewOnly, &endpoint),
            Err(SignalError::ModeForbidden {
                mode: AccessMode::ViewOnly,
                message_kind: "viewport_resize",
            })
        );
        assert!(
            resize
                .validate_for_viewer(AccessMode::Interactive, &endpoint)
                .is_ok()
        );

        let too_fast = SignalMessage::QualityProfile(QualityProfilePayload::high_clarity());
        assert!(matches!(
            too_fast.validate_for_viewer(AccessMode::ViewOnly, &endpoint),
            Err(SignalError::InvalidQualityProfile { .. })
        ));

        let env = SignalEnvelope {
            session_id: SessionId::new("sess-1").unwrap(),
            viewer_id: ViewerId::new("viewer-1").unwrap(),
            seq: 5,
            sent_at: 1_000,
            message: SignalMessage::Heartbeat(HeartbeatPayload {
                client_ts: 1_000,
                rtt_ms: Some(15),
            }),
        };
        assert!(env.validate_sequence(Some(4), Some(1_000)).is_ok());
        assert_eq!(
            env.validate_sequence(Some(5), Some(1_000)),
            Err(SignalError::SequenceRegression {
                last_seq: 5,
                got_seq: 5
            })
        );
        assert_eq!(
            env.validate_sequence(Some(4), Some(1_001)),
            Err(SignalError::ClockRegression {
                last_ts: 1_001,
                got_ts: 1_000
            })
        );
    }
}
