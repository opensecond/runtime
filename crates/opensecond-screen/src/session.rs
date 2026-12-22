//! Deterministic live-screen session state machine and single-controller input arbitration.
//!
//! [`ScreenSessionMachine`] tracks attached viewer leases, enforces `max_concurrent_viewers`,
//! guarantees that the human owner can always preempt interactive control immediately (and release
//! it back), and emits pure [`ScreenCommand`] effects designed to compose cleanly with a VM sleep
//! controller's idle-display timer when active viewers drop to zero.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::endpoint::DisplayEndpointConfig;
use crate::error::{SessionError, TokenError};
use crate::signal::{ControlNoticeKind, ControlNoticePayload, SignalMessage};
use crate::token::ViewerLease;
use crate::types::{AccessMode, HumanId, Principal, SessionId, TokenId, ViewerId, VmId};

/// Default maximum number of concurrent viewers per live-screen session.
pub const DEFAULT_MAX_CONCURRENT_VIEWERS: usize = 4;
/// Upper safety ceiling for configured `max_concurrent_viewers`.
pub const MAX_CONCURRENT_VIEWERS_CEILING: usize = 32;

/// Lifecycle state of the local display sidecar driven by [`ScreenCommand`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidecarState {
    /// Sidecar is stopped (zero attached viewers).
    Stopped,
    /// Sidecar is running (at least one attached viewer).
    Running,
    /// Session is permanently closed.
    Closed,
}

/// Reason active input control was revoked from a viewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlRevokeReason {
    /// Human owner immediately preempted input control.
    OwnerPreempted,
    /// Controller voluntarily released or handed off input control.
    Released,
    /// Controlling viewer detached from the session.
    ViewerDetached,
    /// Controlling viewer's ephemeral capability lease expired.
    LeaseExpired,
    /// Session was closed.
    SessionClosed,
}

/// Static configuration for a [`ScreenSessionMachine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenSessionConfig {
    /// Target VM identifier.
    pub vm_id: VmId,
    /// Unique identifier for this live-screen session.
    pub session_id: SessionId,
    /// Human owner empowered to preempt input control at any time.
    pub owner: HumanId,
    /// Validated local-only `Selkies` display sidecar configuration.
    pub endpoint: DisplayEndpointConfig,
    /// Maximum concurrent attached viewers (`1..=32`).
    pub max_concurrent_viewers: usize,
}

impl ScreenSessionConfig {
    /// Builds a session config with [`DEFAULT_MAX_CONCURRENT_VIEWERS`].
    pub const fn new(
        vm_id: VmId,
        session_id: SessionId,
        owner: HumanId,
        endpoint: DisplayEndpointConfig,
    ) -> Self {
        Self {
            vm_id,
            session_id,
            owner,
            endpoint,
            max_concurrent_viewers: DEFAULT_MAX_CONCURRENT_VIEWERS,
        }
    }

    /// Sets the maximum number of concurrent viewers (`1..=32`).
    #[must_use]
    pub const fn with_max_concurrent_viewers(mut self, max: usize) -> Self {
        self.max_concurrent_viewers = max;
        self
    }

    /// Validates endpoint policy and viewer concurrency bounds.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Endpoint`] or [`SessionError::InvalidConfig`].
    pub fn validate(&self) -> Result<(), SessionError> {
        self.endpoint.validate()?;
        if self.max_concurrent_viewers == 0 {
            return Err(SessionError::InvalidConfig {
                reason: "max_concurrent_viewers must be at least 1",
            });
        }
        if self.max_concurrent_viewers > MAX_CONCURRENT_VIEWERS_CEILING {
            return Err(SessionError::InvalidConfig {
                reason: "max_concurrent_viewers must not exceed 32",
            });
        }
        Ok(())
    }
}

/// Snapshot of one currently attached viewer lease inside [`ScreenSessionMachine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachedViewer {
    /// Viewer connection identifier.
    pub viewer_id: ViewerId,
    /// Authenticated human or agent principal.
    pub principal: Principal,
    /// Granted authority level (`view_only` or `interactive`).
    pub mode: AccessMode,
    /// Redeemed single-use token identifier.
    pub token_id: TokenId,
    /// Attachment timestamp (Unix seconds).
    pub attached_at: u64,
    /// Lease expiration timestamp (Unix seconds).
    pub lease_expires_at: u64,
    /// Most recent heartbeat timestamp (Unix seconds).
    pub last_heartbeat_at: u64,
}

impl AttachedViewer {
    /// Returns `true` if this viewer belongs to the session's human owner.
    pub fn is_owner(&self, owner: &HumanId) -> bool {
        matches!(&self.principal, Principal::Human(id) if id == owner)
    }

    /// Returns `true` when `now >= lease_expires_at`.
    pub const fn is_lease_expired(&self, now: u64) -> bool {
        now >= self.lease_expires_at
    }
}

/// Pure side-effect command emitted by [`ScreenSessionMachine`] transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum ScreenCommand {
    /// Start the validated local `Selkies` display sidecar.
    StartSidecar {
        /// Local-only endpoint configuration to bind.
        endpoint: DisplayEndpointConfig,
    },
    /// Stop the local display sidecar after zero viewers remain or the session closes.
    StopSidecar,
    /// Grant single-controller input authority to a viewer.
    GrantInputControl {
        /// Viewer receiving input authority.
        viewer_id: ViewerId,
        /// Principal receiving input authority.
        principal: Principal,
    },
    /// Revoke single-controller input authority from a viewer.
    RevokeInputControl {
        /// Viewer losing input authority.
        viewer_id: ViewerId,
        /// Principal losing input authority.
        principal: Principal,
        /// Why authority was revoked.
        reason: ControlRevokeReason,
    },
    /// Report the updated attached-viewer count (composes with a VM sleep controller).
    ReportActiveViewers(usize),
}

impl ScreenCommand {
    /// Translates sidecar and control commands into a signaling [`ControlNoticePayload`].
    pub fn to_control_notice(&self) -> Option<ControlNoticePayload> {
        match self {
            Self::StartSidecar { .. } => Some(ControlNoticePayload {
                kind: ControlNoticeKind::SidecarStarting,
                controller: None,
                controller_principal: None,
                reason: None,
            }),
            Self::StopSidecar => Some(ControlNoticePayload {
                kind: ControlNoticeKind::SidecarSleeping,
                controller: None,
                controller_principal: None,
                reason: None,
            }),
            Self::GrantInputControl {
                viewer_id,
                principal,
            } => Some(ControlNoticePayload {
                kind: ControlNoticeKind::ControlGranted,
                controller: Some(viewer_id.clone()),
                controller_principal: Some(principal.clone()),
                reason: None,
            }),
            Self::RevokeInputControl {
                viewer_id,
                principal,
                reason,
            } => {
                let kind = match reason {
                    ControlRevokeReason::OwnerPreempted => ControlNoticeKind::OwnerPreempted,
                    ControlRevokeReason::Released => ControlNoticeKind::ControlReleased,
                    ControlRevokeReason::ViewerDetached
                    | ControlRevokeReason::LeaseExpired
                    | ControlRevokeReason::SessionClosed => ControlNoticeKind::ControlRevoked,
                };
                Some(ControlNoticePayload {
                    kind,
                    controller: Some(viewer_id.clone()),
                    controller_principal: Some(principal.clone()),
                    reason: None,
                })
            }
            Self::ReportActiveViewers(_) => None,
        }
    }
}

/// Pure, deterministic state machine managing viewers, sidecar lifecycle, and input arbitration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenSessionMachine {
    config: ScreenSessionConfig,
    sidecar_state: SidecarState,
    viewers: BTreeMap<ViewerId, AttachedViewer>,
    active_controller: Option<ViewerId>,
    preempted_controller: Option<ViewerId>,
    last_now: Option<u64>,
}

impl ScreenSessionMachine {
    /// Validates `config` and constructs a fresh session in [`SidecarState::Stopped`].
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if `config` or its endpoint policy is invalid.
    pub fn new(config: ScreenSessionConfig) -> Result<Self, SessionError> {
        config.validate()?;
        Ok(Self {
            config,
            sidecar_state: SidecarState::Stopped,
            viewers: BTreeMap::new(),
            active_controller: None,
            preempted_controller: None,
            last_now: None,
        })
    }

    /// Returns the static session configuration.
    pub const fn config(&self) -> &ScreenSessionConfig {
        &self.config
    }

    /// Returns the current [`SidecarState`].
    pub const fn sidecar_state(&self) -> SidecarState {
        self.sidecar_state
    }

    /// Returns the number of currently attached viewers.
    pub fn active_viewer_count(&self) -> usize {
        self.viewers.len()
    }

    /// Returns a read-only map of attached viewers ordered by [`ViewerId`].
    pub const fn viewers(&self) -> &BTreeMap<ViewerId, AttachedViewer> {
        &self.viewers
    }

    /// Looks up one attached viewer by ID.
    pub fn viewer(&self, viewer_id: &ViewerId) -> Option<&AttachedViewer> {
        self.viewers.get(viewer_id)
    }

    /// Returns the viewer currently holding single-controller input authority, if any.
    pub const fn active_controller(&self) -> Option<&ViewerId> {
        self.active_controller.as_ref()
    }

    /// Returns the viewer most recently preempted by the human owner, if still eligible.
    pub const fn preempted_controller(&self) -> Option<&ViewerId> {
        self.preempted_controller.as_ref()
    }

    /// Returns `true` when zero viewers are attached (eligible for display sleep countdown).
    pub fn is_display_idle(&self) -> bool {
        self.viewers.is_empty()
    }

    /// Returns the last monotonic timestamp observed by this session.
    pub const fn last_now(&self) -> Option<u64> {
        self.last_now
    }

    fn ensure_open_and_monotonic(&self, now: u64) -> Result<(), SessionError> {
        if self.sidecar_state == SidecarState::Closed {
            return Err(SessionError::SessionClosed);
        }
        self.check_clock(now)
    }

    fn check_clock(&self, now: u64) -> Result<(), SessionError> {
        if let Some(last_now) = self.last_now
            && now < last_now
        {
            return Err(SessionError::ClockRegression { last_now, now });
        }
        Ok(())
    }

    fn require_attached(&self, viewer_id: &ViewerId) -> Result<&AttachedViewer, SessionError> {
        self.viewers
            .get(viewer_id)
            .ok_or_else(|| SessionError::ViewerNotAttached {
                viewer_id: viewer_id.clone(),
            })
    }

    /// Attaches a viewer using a redeemed [`ViewerLease`].
    ///
    /// Transitions [`SidecarState::Stopped`] to [`SidecarState::Running`] on `0 -> 1` viewers and
    /// emits [`ScreenCommand::StartSidecar`] followed by [`ScreenCommand::ReportActiveViewers`].
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] without mutating state if the session is closed, clock regresses,
    /// lease scope or validity fails, the viewer ID is duplicated, or `max_concurrent_viewers` is
    /// reached.
    pub fn attach_viewer(
        &mut self,
        lease: ViewerLease,
        now: u64,
    ) -> Result<Vec<ScreenCommand>, SessionError> {
        self.ensure_open_and_monotonic(now)?;
        if lease.vm_id != self.config.vm_id {
            return Err(SessionError::Token(TokenError::ScopeMismatch {
                field: "vm_id",
                expected: self.config.vm_id.to_string(),
                found: lease.vm_id.to_string(),
            }));
        }
        if lease.session_id != self.config.session_id {
            return Err(SessionError::Token(TokenError::ScopeMismatch {
                field: "session_id",
                expected: self.config.session_id.to_string(),
                found: lease.session_id.to_string(),
            }));
        }
        if now < lease.redeemed_at {
            return Err(SessionError::Token(TokenError::NotYetValid {
                issued_at: lease.redeemed_at,
                now,
            }));
        }
        if lease.is_expired(now) {
            return Err(SessionError::Token(TokenError::Expired {
                expires_at: lease.expires_at,
                now,
            }));
        }
        if self.viewers.contains_key(&lease.viewer_id) {
            return Err(SessionError::ViewerAlreadyAttached {
                viewer_id: lease.viewer_id,
            });
        }
        if self.viewers.len() >= self.config.max_concurrent_viewers {
            return Err(SessionError::MaxViewersReached {
                max: self.config.max_concurrent_viewers,
            });
        }

        let was_idle = self.viewers.is_empty();
        self.viewers.insert(
            lease.viewer_id.clone(),
            AttachedViewer {
                viewer_id: lease.viewer_id,
                principal: lease.principal,
                mode: lease.mode,
                token_id: lease.token_id,
                attached_at: now,
                lease_expires_at: lease.expires_at,
                last_heartbeat_at: now,
            },
        );
        self.last_now = Some(now);

        let mut cmds = Vec::with_capacity(2);
        if was_idle {
            self.sidecar_state = SidecarState::Running;
            cmds.push(ScreenCommand::StartSidecar {
                endpoint: self.config.endpoint.clone(),
            });
        }
        cmds.push(ScreenCommand::ReportActiveViewers(self.viewers.len()));
        Ok(cmds)
    }

    /// Requests single-controller input authority for `viewer_id`.
    ///
    /// If the human owner requests control while a non-owner holds it, the non-owner is preempted
    /// immediately and remembered as `preempted_controller` for [`Self::release_control_back`].
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] without mutating state on closed session, clock regression,
    /// missing viewer, expired lease, `view_only` mode, or active contention.
    pub fn request_control(
        &mut self,
        viewer_id: &ViewerId,
        now: u64,
    ) -> Result<Vec<ScreenCommand>, SessionError> {
        self.ensure_open_and_monotonic(now)?;
        let requester = self.require_attached(viewer_id)?.clone();
        if requester.is_lease_expired(now) {
            return Err(SessionError::Token(TokenError::Expired {
                expires_at: requester.lease_expires_at,
                now,
            }));
        }
        if !requester.mode.allows_input() {
            return Err(SessionError::InteractiveModeRequired {
                viewer_id: viewer_id.clone(),
            });
        }

        if let Some(ref holder_id) = self.active_controller {
            if holder_id == viewer_id {
                self.last_now = Some(now);
                return Ok(Vec::new());
            }
            let holder = self.require_attached(holder_id)?.clone();
            let requester_is_owner = requester.is_owner(&self.config.owner);
            let holder_is_owner = holder.is_owner(&self.config.owner);
            if requester_is_owner && !holder_is_owner {
                self.preempted_controller = Some(holder.viewer_id.clone());
                self.active_controller = Some(viewer_id.clone());
                self.last_now = Some(now);
                return Ok(vec![
                    ScreenCommand::RevokeInputControl {
                        viewer_id: holder.viewer_id,
                        principal: holder.principal,
                        reason: ControlRevokeReason::OwnerPreempted,
                    },
                    ScreenCommand::GrantInputControl {
                        viewer_id: requester.viewer_id,
                        principal: requester.principal,
                    },
                ]);
            }
            if holder_is_owner && !requester_is_owner {
                return Err(SessionError::ControlHeldByOwner {
                    owner: holder.principal,
                });
            }
            return Err(SessionError::ControlHeldByOther {
                holder: holder.viewer_id,
            });
        }

        self.active_controller = Some(viewer_id.clone());
        self.last_now = Some(now);
        Ok(vec![ScreenCommand::GrantInputControl {
            viewer_id: requester.viewer_id,
            principal: requester.principal,
        }])
    }

    /// Immediately grants input control to an attached, unexpired, interactive human owner,
    /// preempting any current non-owner controller.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] without mutating state if `viewer_id` is not attached, does not
    /// belong to the configured human owner, has `view_only` mode, or has an expired lease.
    pub fn owner_take_control(
        &mut self,
        viewer_id: &ViewerId,
        now: u64,
    ) -> Result<Vec<ScreenCommand>, SessionError> {
        self.ensure_open_and_monotonic(now)?;
        let owner_viewer = self.require_attached(viewer_id)?.clone();
        if !owner_viewer.is_owner(&self.config.owner) {
            return Err(SessionError::OwnerMismatch {
                expected: Principal::Human(self.config.owner.clone()),
                found: owner_viewer.principal,
            });
        }
        if owner_viewer.is_lease_expired(now) {
            return Err(SessionError::Token(TokenError::Expired {
                expires_at: owner_viewer.lease_expires_at,
                now,
            }));
        }
        if !owner_viewer.mode.allows_input() {
            return Err(SessionError::InteractiveModeRequired {
                viewer_id: viewer_id.clone(),
            });
        }

        let Some(prev_id) = self.active_controller.clone() else {
            self.active_controller = Some(viewer_id.clone());
            self.last_now = Some(now);
            return Ok(vec![ScreenCommand::GrantInputControl {
                viewer_id: owner_viewer.viewer_id,
                principal: owner_viewer.principal,
            }]);
        };
        if &prev_id == viewer_id {
            self.last_now = Some(now);
            return Ok(Vec::new());
        }

        let prev = self.require_attached(&prev_id)?.clone();
        self.preempted_controller = Some(prev.viewer_id.clone());
        self.active_controller = Some(viewer_id.clone());
        self.last_now = Some(now);
        Ok(vec![
            ScreenCommand::RevokeInputControl {
                viewer_id: prev.viewer_id,
                principal: prev.principal,
                reason: ControlRevokeReason::OwnerPreempted,
            },
            ScreenCommand::GrantInputControl {
                viewer_id: owner_viewer.viewer_id,
                principal: owner_viewer.principal,
            },
        ])
    }

    /// Voluntarily releases active input control, leaving the session uncontrolled.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if the session is closed, clock regresses, viewer is unattached,
    /// or viewer does not hold active control.
    pub fn release_control(
        &mut self,
        viewer_id: &ViewerId,
        now: u64,
    ) -> Result<Vec<ScreenCommand>, SessionError> {
        self.ensure_open_and_monotonic(now)?;
        let viewer = self.require_attached(viewer_id)?.clone();
        if self.active_controller.as_ref() != Some(viewer_id) {
            return Err(SessionError::NotController {
                viewer_id: viewer_id.clone(),
            });
        }
        self.active_controller = None;
        self.preempted_controller = None;
        self.last_now = Some(now);
        Ok(vec![ScreenCommand::RevokeInputControl {
            viewer_id: viewer.viewer_id,
            principal: viewer.principal,
            reason: ControlRevokeReason::Released,
        }])
    }

    /// Releases input control from the human owner and restores it to the previously preempted
    /// viewer if that viewer is still attached, `interactive`, and unexpired.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if the session is closed, clock regresses, caller is not the
    /// attached human owner, or caller does not hold active control.
    pub fn release_control_back(
        &mut self,
        owner_viewer_id: &ViewerId,
        now: u64,
    ) -> Result<Vec<ScreenCommand>, SessionError> {
        self.ensure_open_and_monotonic(now)?;
        let owner_viewer = self.require_attached(owner_viewer_id)?.clone();
        if !owner_viewer.is_owner(&self.config.owner) {
            return Err(SessionError::OwnerMismatch {
                expected: Principal::Human(self.config.owner.clone()),
                found: owner_viewer.principal,
            });
        }
        if self.active_controller.as_ref() != Some(owner_viewer_id) {
            return Err(SessionError::NotController {
                viewer_id: owner_viewer_id.clone(),
            });
        }

        let mut cmds = vec![ScreenCommand::RevokeInputControl {
            viewer_id: owner_viewer.viewer_id,
            principal: owner_viewer.principal,
            reason: ControlRevokeReason::Released,
        }];
        let candidate = self.preempted_controller.take();
        self.active_controller = None;

        if let Some(prev_id) = candidate
            && let Some(prev) = self.viewers.get(&prev_id)
            && prev.mode.allows_input()
            && !prev.is_lease_expired(now)
        {
            self.active_controller = Some(prev_id.clone());
            cmds.push(ScreenCommand::GrantInputControl {
                viewer_id: prev_id,
                principal: prev.principal.clone(),
            });
        }
        self.last_now = Some(now);
        Ok(cmds)
    }

    /// Explicitly transfers input control from the current controller to another attached,
    /// unexpired, interactive viewer.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if the session is closed, clock regresses, target equals source,
    /// source is not the controller, or target is unattached, `view_only`, or expired.
    pub fn hand_off_control(
        &mut self,
        from_viewer_id: &ViewerId,
        to_viewer_id: &ViewerId,
        now: u64,
    ) -> Result<Vec<ScreenCommand>, SessionError> {
        self.ensure_open_and_monotonic(now)?;
        if from_viewer_id == to_viewer_id {
            return Err(SessionError::InvalidHandoff {
                reason: "source and target viewer must differ",
            });
        }
        let from_viewer = self.require_attached(from_viewer_id)?.clone();
        if self.active_controller.as_ref() != Some(from_viewer_id) {
            return Err(SessionError::NotController {
                viewer_id: from_viewer_id.clone(),
            });
        }
        let to_viewer = self.require_attached(to_viewer_id)?.clone();
        if to_viewer.is_lease_expired(now) {
            return Err(SessionError::Token(TokenError::Expired {
                expires_at: to_viewer.lease_expires_at,
                now,
            }));
        }
        if !to_viewer.mode.allows_input() {
            return Err(SessionError::InteractiveModeRequired {
                viewer_id: to_viewer_id.clone(),
            });
        }

        self.preempted_controller = None;
        self.active_controller = Some(to_viewer.viewer_id.clone());
        self.last_now = Some(now);
        Ok(vec![
            ScreenCommand::RevokeInputControl {
                viewer_id: from_viewer.viewer_id,
                principal: from_viewer.principal,
                reason: ControlRevokeReason::Released,
            },
            ScreenCommand::GrantInputControl {
                viewer_id: to_viewer.viewer_id,
                principal: to_viewer.principal,
            },
        ])
    }

    /// Detaches an attached viewer, revoking control if held and stopping the sidecar when the
    /// viewer count drops to zero.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if the session is closed, clock regresses, or viewer is missing.
    pub fn detach_viewer(
        &mut self,
        viewer_id: &ViewerId,
        now: u64,
    ) -> Result<Vec<ScreenCommand>, SessionError> {
        self.ensure_open_and_monotonic(now)?;
        if !self.viewers.contains_key(viewer_id) {
            return Err(SessionError::ViewerNotAttached {
                viewer_id: viewer_id.clone(),
            });
        }
        let Some(removed) = self.viewers.remove(viewer_id) else {
            return Err(SessionError::ViewerNotAttached {
                viewer_id: viewer_id.clone(),
            });
        };

        let mut cmds = Vec::with_capacity(3);
        if self.active_controller.as_ref() == Some(viewer_id) {
            self.active_controller = None;
            cmds.push(ScreenCommand::RevokeInputControl {
                viewer_id: removed.viewer_id,
                principal: removed.principal,
                reason: ControlRevokeReason::ViewerDetached,
            });
        }
        if self.preempted_controller.as_ref() == Some(viewer_id) {
            self.preempted_controller = None;
        }
        let count = self.viewers.len();
        cmds.push(ScreenCommand::ReportActiveViewers(count));
        if count == 0 && self.sidecar_state == SidecarState::Running {
            self.sidecar_state = SidecarState::Stopped;
            cmds.push(ScreenCommand::StopSidecar);
        }
        self.last_now = Some(now);
        Ok(cmds)
    }

    /// Evicts every attached viewer whose capability lease has expired at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::ClockRegression`] if `now` precedes the last observed timestamp.
    pub fn expire_leases(&mut self, now: u64) -> Result<Vec<ScreenCommand>, SessionError> {
        self.check_clock(now)?;
        if self.sidecar_state == SidecarState::Closed {
            self.last_now = Some(now);
            return Ok(Vec::new());
        }

        let expired_ids: Vec<ViewerId> = self
            .viewers
            .iter()
            .filter(|(_, viewer)| viewer.is_lease_expired(now))
            .map(|(id, _)| id.clone())
            .collect();

        self.last_now = Some(now);
        if expired_ids.is_empty() {
            return Ok(Vec::new());
        }

        let mut cmds = Vec::new();
        for id in expired_ids {
            if let Some(removed) = self.viewers.remove(&id) {
                if self.active_controller.as_ref() == Some(&id) {
                    self.active_controller = None;
                    cmds.push(ScreenCommand::RevokeInputControl {
                        viewer_id: removed.viewer_id,
                        principal: removed.principal,
                        reason: ControlRevokeReason::LeaseExpired,
                    });
                }
                if self.preempted_controller.as_ref() == Some(&id) {
                    self.preempted_controller = None;
                }
            }
        }

        let count = self.viewers.len();
        cmds.push(ScreenCommand::ReportActiveViewers(count));
        if count == 0 && self.sidecar_state == SidecarState::Running {
            self.sidecar_state = SidecarState::Stopped;
            cmds.push(ScreenCommand::StopSidecar);
        }
        Ok(cmds)
    }

    /// Validates an inbound viewer signaling message against session state, lease expiry, access
    /// mode, endpoint frame-rate limits, and active input control (for `ViewportResize`).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] without mutating state if validation or authorization fails.
    pub fn record_signal(
        &mut self,
        viewer_id: &ViewerId,
        message: &SignalMessage,
        now: u64,
    ) -> Result<(), SessionError> {
        self.ensure_open_and_monotonic(now)?;
        let viewer = self.require_attached(viewer_id)?.clone();
        if viewer.is_lease_expired(now) {
            return Err(SessionError::Token(TokenError::Expired {
                expires_at: viewer.lease_expires_at,
                now,
            }));
        }
        message.validate_for_viewer(viewer.mode, &self.config.endpoint)?;
        if matches!(message, SignalMessage::ViewportResize(_))
            && self.active_controller.as_ref() != Some(viewer_id)
        {
            return Err(SessionError::NotController {
                viewer_id: viewer_id.clone(),
            });
        }
        if matches!(message, SignalMessage::Heartbeat(_))
            && let Some(entry) = self.viewers.get_mut(viewer_id)
        {
            entry.last_heartbeat_at = now;
        }
        self.last_now = Some(now);
        Ok(())
    }

    /// Permanently closes the session, revoking control, reporting zero viewers if any were
    /// attached, and stopping the sidecar if running. Idempotent once closed.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::ClockRegression`] if `now` precedes the last observed timestamp.
    pub fn close(&mut self, now: u64) -> Result<Vec<ScreenCommand>, SessionError> {
        self.check_clock(now)?;
        if self.sidecar_state == SidecarState::Closed {
            self.last_now = Some(now);
            return Ok(Vec::new());
        }

        let mut cmds = Vec::new();
        if let Some(controller_id) = self.active_controller.take()
            && let Some(controller) = self.viewers.get(&controller_id)
        {
            cmds.push(ScreenCommand::RevokeInputControl {
                viewer_id: controller.viewer_id.clone(),
                principal: controller.principal.clone(),
                reason: ControlRevokeReason::SessionClosed,
            });
        }
        if !self.viewers.is_empty() {
            self.viewers.clear();
            cmds.push(ScreenCommand::ReportActiveViewers(0));
        }
        if self.sidecar_state == SidecarState::Running {
            cmds.push(ScreenCommand::StopSidecar);
        }
        self.preempted_controller = None;
        self.sidecar_state = SidecarState::Closed;
        self.last_now = Some(now);
        Ok(cmds)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signal::{HeartbeatPayload, ViewportResizePayload};

    fn make_session(max_viewers: usize) -> ScreenSessionMachine {
        let cfg = ScreenSessionConfig::new(
            VmId::new("vm-1").unwrap(),
            SessionId::new("sess-1").unwrap(),
            HumanId::new("owner").unwrap(),
            DisplayEndpointConfig::loopback_tcp(8080),
        )
        .with_max_concurrent_viewers(max_viewers);
        ScreenSessionMachine::new(cfg).unwrap()
    }

    fn make_lease(
        viewer: &str,
        principal: Principal,
        mode: AccessMode,
        tok: &str,
        redeemed_at: u64,
        expires_at: u64,
    ) -> ViewerLease {
        ViewerLease {
            token_id: TokenId::new(tok).unwrap(),
            vm_id: VmId::new("vm-1").unwrap(),
            session_id: SessionId::new("sess-1").unwrap(),
            viewer_id: ViewerId::new(viewer).unwrap(),
            principal,
            mode,
            issued_at: redeemed_at,
            redeemed_at,
            expires_at,
        }
    }

    #[test]
    fn owner_preempts_agent_and_releases_control_back() {
        let mut session = make_session(4);
        let agent_v = ViewerId::new("agent-tab").unwrap();
        let owner_v = ViewerId::new("owner-tab").unwrap();

        let cmds = session
            .attach_viewer(
                make_lease(
                    "agent-tab",
                    Principal::agent("bot").unwrap(),
                    AccessMode::Interactive,
                    "t1",
                    100,
                    300,
                ),
                100,
            )
            .unwrap();
        assert_eq!(
            cmds,
            vec![
                ScreenCommand::StartSidecar {
                    endpoint: session.config().endpoint.clone()
                },
                ScreenCommand::ReportActiveViewers(1),
            ]
        );
        assert_eq!(session.sidecar_state(), SidecarState::Running);

        session.request_control(&agent_v, 101).unwrap();
        assert_eq!(session.active_controller(), Some(&agent_v));

        let cmds = session
            .attach_viewer(
                make_lease(
                    "owner-tab",
                    Principal::human("owner").unwrap(),
                    AccessMode::Interactive,
                    "t2",
                    105,
                    300,
                ),
                105,
            )
            .unwrap();
        assert_eq!(cmds, vec![ScreenCommand::ReportActiveViewers(2)]);

        // Owner preempts immediately via owner_take_control.
        let cmds = session.owner_take_control(&owner_v, 106).unwrap();
        assert_eq!(
            cmds,
            vec![
                ScreenCommand::RevokeInputControl {
                    viewer_id: agent_v.clone(),
                    principal: Principal::agent("bot").unwrap(),
                    reason: ControlRevokeReason::OwnerPreempted,
                },
                ScreenCommand::GrantInputControl {
                    viewer_id: owner_v.clone(),
                    principal: Principal::human("owner").unwrap(),
                },
            ]
        );
        assert_eq!(session.active_controller(), Some(&owner_v));

        // Agent cannot displace owner.
        assert!(matches!(
            session.request_control(&agent_v, 107),
            Err(SessionError::ControlHeldByOwner { .. })
        ));

        // Owner releases control back to agent.
        let cmds = session.release_control_back(&owner_v, 110).unwrap();
        assert_eq!(
            cmds,
            vec![
                ScreenCommand::RevokeInputControl {
                    viewer_id: owner_v.clone(),
                    principal: Principal::human("owner").unwrap(),
                    reason: ControlRevokeReason::Released,
                },
                ScreenCommand::GrantInputControl {
                    viewer_id: agent_v.clone(),
                    principal: Principal::agent("bot").unwrap(),
                },
            ]
        );
        assert_eq!(session.active_controller(), Some(&agent_v));
    }

    #[test]
    fn enforces_max_viewers_resize_auth_expiry_and_stop_sidecar() {
        let mut session = make_session(1);
        let v1 = ViewerId::new("v1").unwrap();
        session
            .attach_viewer(
                make_lease(
                    "v1",
                    Principal::agent("bot").unwrap(),
                    AccessMode::Interactive,
                    "t1",
                    10,
                    50,
                ),
                10,
            )
            .unwrap();

        let err = session.attach_viewer(
            make_lease(
                "v2",
                Principal::human("owner").unwrap(),
                AccessMode::ViewOnly,
                "t2",
                11,
                50,
            ),
            11,
        );
        assert_eq!(err, Err(SessionError::MaxViewersReached { max: 1 }));

        // ViewportResize requires holding active control.
        let resize = SignalMessage::ViewportResize(ViewportResizePayload {
            width: 1280,
            height: 720,
            scale_factor_pct: 100,
        });
        assert_eq!(
            session.record_signal(&v1, &resize, 12),
            Err(SessionError::NotController {
                viewer_id: v1.clone()
            })
        );
        session.request_control(&v1, 13).unwrap();
        session.record_signal(&v1, &resize, 14).unwrap();
        session
            .record_signal(
                &v1,
                &SignalMessage::Heartbeat(HeartbeatPayload {
                    client_ts: 15,
                    rtt_ms: Some(10),
                }),
                15,
            )
            .unwrap();
        assert_eq!(session.viewer(&v1).unwrap().last_heartbeat_at, 15);

        // Lease expiry drops viewer to 0 and stops sidecar.
        let cmds = session.expire_leases(50).unwrap();
        assert_eq!(
            cmds,
            vec![
                ScreenCommand::RevokeInputControl {
                    viewer_id: v1,
                    principal: Principal::agent("bot").unwrap(),
                    reason: ControlRevokeReason::LeaseExpired,
                },
                ScreenCommand::ReportActiveViewers(0),
                ScreenCommand::StopSidecar,
            ]
        );
        assert_eq!(session.sidecar_state(), SidecarState::Stopped);
        assert!(session.is_display_idle());
    }

    #[test]
    fn handoff_and_close_behave_cleanly() {
        let mut session = make_session(3);
        let a = ViewerId::new("a").unwrap();
        let b = ViewerId::new("b").unwrap();
        session
            .attach_viewer(
                make_lease(
                    "a",
                    Principal::agent("a").unwrap(),
                    AccessMode::Interactive,
                    "t1",
                    10,
                    100,
                ),
                10,
            )
            .unwrap();
        session
            .attach_viewer(
                make_lease(
                    "b",
                    Principal::agent("b").unwrap(),
                    AccessMode::Interactive,
                    "t2",
                    10,
                    100,
                ),
                10,
            )
            .unwrap();
        session.request_control(&a, 11).unwrap();
        let cmds = session.hand_off_control(&a, &b, 12).unwrap();
        assert_eq!(cmds.len(), 2);
        assert_eq!(session.active_controller(), Some(&b));

        let cmds = session.close(13).unwrap();
        assert_eq!(
            cmds,
            vec![
                ScreenCommand::RevokeInputControl {
                    viewer_id: b,
                    principal: Principal::agent("b").unwrap(),
                    reason: ControlRevokeReason::SessionClosed,
                },
                ScreenCommand::ReportActiveViewers(0),
                ScreenCommand::StopSidecar,
            ]
        );
        assert_eq!(session.sidecar_state(), SidecarState::Closed);
        assert_eq!(session.close(14).unwrap(), vec![]);
        assert_eq!(session.expire_leases(15).unwrap(), vec![]);
        assert!(matches!(
            session.request_control(&a, 16),
            Err(SessionError::SessionClosed)
        ));
    }
}
