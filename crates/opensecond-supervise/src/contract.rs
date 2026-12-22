//! 7-state Work Contract lifecycle with monotonic fencing tokens and lease expiry guards.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::ContractError;
use crate::types::{AgentId, FenceToken, Principal, WorkId};

/// Time-bounded exclusive lease held by an agent on a [`WorkContract`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WorkLease {
    /// Agent currently holding the execution lease.
    pub holder: AgentId,
    /// Strictly monotonic fencing token bound to this acquisition.
    pub fence: FenceToken,
    /// Unix timestamp (seconds) when the lease was acquired.
    pub acquired_at: u64,
    /// Unix timestamp (seconds) of acquisition or most recent renewal.
    pub heartbeat_at: u64,
    /// Exclusive expiration bound: active iff `acquired_at <= now < expires_at`.
    pub expires_at: u64,
}

impl WorkLease {
    /// Returns `true` when `now` lies within `[acquired_at, expires_at)`.
    pub const fn is_active(&self, now: u64) -> bool {
        now >= self.acquired_at && now < self.expires_at
    }

    /// Returns `true` when `now >= expires_at`.
    pub const fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }

    /// Returns whole seconds remaining until expiry, or `0` if expired.
    pub const fn remaining_secs(&self, now: u64) -> u64 {
        self.expires_at.saturating_sub(now)
    }
}

/// Lifecycle state of a [`WorkContract`] (7 states, with `Failed` and `Canceled` as terminal
/// abort outcomes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkState {
    /// Queued and eligible for lease acquisition.
    Pending,
    /// Claimed under a fenced [`WorkLease`], awaiting active start.
    Leased {
        /// Active or expired execution lease.
        lease: WorkLease,
    },
    /// Actively executing under a fenced [`WorkLease`].
    Working {
        /// Active or expired execution lease.
        lease: WorkLease,
        /// Unix timestamp (seconds) when execution entered `Working`.
        started_at: u64,
    },
    /// Parked while one or more delegated child contracts finish.
    WaitingChild {
        /// Child work identifiers awaited by this contract.
        children: BTreeSet<WorkId>,
        /// Unix timestamp (seconds) when waiting began.
        since: u64,
    },
    /// Paused awaiting intervention by a supervisor or human root.
    Escalated {
        /// Target principal woken to resolve the escalation.
        escalated_to: Principal,
        /// Concise reason explaining why escalation fired.
        reason: String,
        /// Unix timestamp (seconds) when escalation began.
        since: u64,
    },
    /// Irreversibly finished.
    Done {
        /// Unix timestamp (seconds) when completion was recorded.
        completed_at: u64,
        /// Whether completion passed independent verification.
        verified: bool,
    },
    /// Irreversibly terminated due to failure.
    Failed {
        /// Unix timestamp (seconds) when failure was recorded.
        failed_at: u64,
        /// Human-readable failure summary.
        reason: String,
    },
    /// Irreversibly canceled before completion.
    Canceled {
        /// Unix timestamp (seconds) when cancellation was recorded.
        canceled_at: u64,
        /// Human-readable cancellation summary.
        reason: String,
    },
}

impl WorkState {
    /// Returns `true` for irreversible terminal states (`Done`, `Failed`, `Canceled`).
    pub const fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Done { .. } | Self::Failed { .. } | Self::Canceled { .. }
        )
    }

    /// Returns the canonical snake-case state name.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Leased { .. } => "leased",
            Self::Working { .. } => "working",
            Self::WaitingChild { .. } => "waiting_child",
            Self::Escalated { .. } => "escalated",
            Self::Done { .. } => "done",
            Self::Failed { .. } => "failed",
            Self::Canceled { .. } => "canceled",
        }
    }

    /// Returns the attached [`WorkLease`], if the contract is in `Leased` or `Working`.
    pub const fn lease(&self) -> Option<&WorkLease> {
        match self {
            Self::Leased { lease } | Self::Working { lease, .. } => Some(lease),
            _ => None,
        }
    }
}

/// Returns `true` if a direct state transition from `from` to `to` is permitted.
pub const fn can_transition(from: &WorkState, to: &WorkState) -> bool {
    if from.is_terminal() {
        return false;
    }
    match from {
        WorkState::Pending => matches!(
            to,
            WorkState::Leased { .. } | WorkState::Escalated { .. } | WorkState::Canceled { .. }
        ),
        WorkState::Leased { .. } => matches!(
            to,
            WorkState::Working { .. }
                | WorkState::Pending
                | WorkState::Escalated { .. }
                | WorkState::Failed { .. }
                | WorkState::Canceled { .. }
        ),
        WorkState::Working { .. } => matches!(
            to,
            WorkState::WaitingChild { .. }
                | WorkState::Pending
                | WorkState::Escalated { .. }
                | WorkState::Done { .. }
                | WorkState::Failed { .. }
                | WorkState::Canceled { .. }
        ),
        WorkState::WaitingChild { .. } | WorkState::Escalated { .. } => {
            matches!(
                to,
                WorkState::Pending
                    | WorkState::Escalated { .. }
                    | WorkState::Failed { .. }
                    | WorkState::Canceled { .. }
            ) && !matches!(
                (from, to),
                (WorkState::Escalated { .. }, WorkState::Escalated { .. })
            )
        }
        WorkState::Done { .. } | WorkState::Failed { .. } | WorkState::Canceled { .. } => false,
    }
}

/// Validates a transition from `from` to `to`, reporting terminal irreversibility distinctly.
///
/// # Errors
///
/// Returns [`ContractError::TerminalState`] if `from` is terminal, or
/// [`ContractError::InvalidTransition`] if the edge is disallowed.
pub fn check_transition(
    work_id: &WorkId,
    from: &WorkState,
    to: &WorkState,
) -> Result<(), ContractError> {
    if from.is_terminal() {
        return Err(ContractError::TerminalState {
            work_id: work_id.clone(),
            state: from.name(),
        });
    }
    if !can_transition(from, to) {
        return Err(ContractError::InvalidTransition {
            work_id: work_id.clone(),
            from: from.name(),
            to: to.name(),
        });
    }
    Ok(())
}

/// Durable ownership contract separating accountable `owner`/`supervisor` from fenced execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkContract {
    /// Unique work identifier.
    pub id: WorkId,
    /// Optional parent work contract if delegated from another task.
    pub parent: Option<WorkId>,
    /// Directly responsible principal for delivering the outcome.
    pub owner: Principal,
    /// Direct supervisor woken first on blockers, budget breaches, or stalls.
    pub supervisor: Principal,
    /// Whether this contract is an internal delegation kept out of the main home view.
    pub delegated_internal: bool,
    /// Current lifecycle state.
    pub state: WorkState,
    /// Monotonically increasing fencing token (`0` before first lease).
    pub current_fence: FenceToken,
    /// Total lease acquisition attempts started so far.
    pub attempts: u32,
    /// Creation timestamp (Unix seconds).
    pub created_at: u64,
    /// Most recent mutation timestamp (Unix seconds).
    pub updated_at: u64,
}

impl WorkContract {
    /// Creates a new top-level [`WorkContract`] in [`WorkState::Pending`].
    pub const fn new(id: WorkId, owner: Principal, supervisor: Principal, created_at: u64) -> Self {
        Self {
            id,
            parent: None,
            owner,
            supervisor,
            delegated_internal: false,
            state: WorkState::Pending,
            current_fence: FenceToken::ZERO,
            attempts: 0,
            created_at,
            updated_at: created_at,
        }
    }

    /// Creates a delegated internal child [`WorkContract`] linked to `parent`.
    pub const fn new_child(
        id: WorkId,
        parent: WorkId,
        owner: Principal,
        supervisor: Principal,
        created_at: u64,
    ) -> Self {
        Self {
            id,
            parent: Some(parent),
            owner,
            supervisor,
            delegated_internal: true,
            state: WorkState::Pending,
            current_fence: FenceToken::ZERO,
            attempts: 0,
            created_at,
            updated_at: created_at,
        }
    }

    /// Returns `true` when the contract is in a terminal irreversible state.
    pub const fn is_terminal(&self) -> bool {
        self.state.is_terminal()
    }

    /// Returns the attached [`WorkLease`], if currently `Leased` or `Working`.
    pub const fn lease(&self) -> Option<&WorkLease> {
        self.state.lease()
    }

    /// Verifies that `(holder, fence)` matches the active, non-expired lease at `now`.
    ///
    /// Stale fences are rejected before terminal checks so a displaced zombie writer always
    /// observes [`ContractError::StaleFence`].
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] on stale/zero fence, terminal state, non-leased state, clock
    /// regression, lease expiry, or holder mismatch.
    pub fn verify_active_lease(
        &self,
        holder: &AgentId,
        fence: FenceToken,
        now: u64,
    ) -> Result<&WorkLease, ContractError> {
        self.verify_active_lease_for(holder, fence, "leased_mutation", now)
    }

    fn verify_active_lease_for(
        &self,
        holder: &AgentId,
        fence: FenceToken,
        target: &'static str,
        now: u64,
    ) -> Result<&WorkLease, ContractError> {
        if fence < self.current_fence {
            return Err(ContractError::StaleFence {
                work_id: self.id.clone(),
                presented: fence,
                current: self.current_fence,
            });
        }
        if self.is_terminal() {
            return Err(ContractError::TerminalState {
                work_id: self.id.clone(),
                state: self.state.name(),
            });
        }
        if fence.is_zero() && self.current_fence.is_zero() {
            return Err(ContractError::ZeroFence);
        }
        if fence != self.current_fence {
            return Err(ContractError::StaleFence {
                work_id: self.id.clone(),
                presented: fence,
                current: self.current_fence,
            });
        }
        let lease = self
            .state
            .lease()
            .ok_or_else(|| ContractError::InvalidTransition {
                work_id: self.id.clone(),
                from: self.state.name(),
                to: target,
            })?;
        let min_time = lease.acquired_at.max(lease.heartbeat_at);
        if now < min_time {
            return Err(ContractError::ClockRegression {
                previous: min_time,
                now,
            });
        }
        if lease.is_expired(now) {
            return Err(ContractError::LeaseExpired {
                work_id: self.id.clone(),
                expires_at: lease.expires_at,
                now,
            });
        }
        if &lease.holder != holder {
            return Err(ContractError::HolderMismatch {
                work_id: self.id.clone(),
                expected: lease.holder.clone(),
                presented: holder.clone(),
            });
        }
        Ok(lease)
    }

    fn ensure_not_regressed(&self, now: u64) -> Result<(), ContractError> {
        if now < self.updated_at {
            return Err(ContractError::ClockRegression {
                previous: self.updated_at,
                now,
            });
        }
        Ok(())
    }

    fn validate_reason(reason: impl Into<String>) -> Result<String, ContractError> {
        let text = reason.into();
        if text.trim().is_empty() {
            return Err(ContractError::EmptyReason);
        }
        Ok(text)
    }

    fn check_unleased_writable(&self, now: u64) -> Result<(), ContractError> {
        if self.is_terminal() {
            return Err(ContractError::TerminalState {
                work_id: self.id.clone(),
                state: self.state.name(),
            });
        }
        if let Some(lease) = self.state.lease() {
            return if lease.is_expired(now) {
                Err(ContractError::LeaseExpired {
                    work_id: self.id.clone(),
                    expires_at: lease.expires_at,
                    now,
                })
            } else {
                Err(ContractError::LeaseStillActive {
                    work_id: self.id.clone(),
                    expires_at: lease.expires_at,
                    now,
                })
            };
        }
        self.ensure_not_regressed(now)?;
        Ok(())
    }

    /// Acquires an exclusive fenced lease from [`WorkState::Pending`].
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] if `ttl_secs == 0`, the state is not `Pending`, `now` regresses,
    /// or `current_fence`/`expires_at` overflows.
    pub fn acquire_lease(
        &mut self,
        holder: AgentId,
        ttl_secs: u64,
        now: u64,
    ) -> Result<WorkLease, ContractError> {
        if ttl_secs == 0 {
            return Err(ContractError::InvalidLeaseTtl { ttl_secs });
        }
        if !matches!(self.state, WorkState::Pending) {
            return if self.is_terminal() {
                Err(ContractError::TerminalState {
                    work_id: self.id.clone(),
                    state: self.state.name(),
                })
            } else if let Some(lease) = self.state.lease() {
                if lease.is_expired(now) {
                    Err(ContractError::LeaseExpired {
                        work_id: self.id.clone(),
                        expires_at: lease.expires_at,
                        now,
                    })
                } else {
                    Err(ContractError::LeaseStillActive {
                        work_id: self.id.clone(),
                        expires_at: lease.expires_at,
                        now,
                    })
                }
            } else {
                Err(ContractError::InvalidTransition {
                    work_id: self.id.clone(),
                    from: self.state.name(),
                    to: "leased",
                })
            };
        }
        self.ensure_not_regressed(now)?;
        let next_fence = self.current_fence.next()?;
        let expires_at = now
            .checked_add(ttl_secs)
            .ok_or(ContractError::TimestampOverflow {
                base: now,
                delta: ttl_secs,
            })?;
        let lease = WorkLease {
            holder,
            fence: next_fence,
            acquired_at: now,
            heartbeat_at: now,
            expires_at,
        };
        let next = WorkState::Leased {
            lease: lease.clone(),
        };
        check_transition(&self.id, &self.state, &next)?;
        self.state = next;
        self.current_fence = next_fence;
        self.attempts = self.attempts.saturating_add(1);
        self.updated_at = now;
        Ok(lease)
    }

    /// Renews an active lease in `Leased` or `Working`, preserving its `fence`.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] if `ttl_secs == 0`, the lease check fails, or `expires_at`
    /// overflows.
    pub fn renew_lease(
        &mut self,
        holder: &AgentId,
        fence: FenceToken,
        ttl_secs: u64,
        now: u64,
    ) -> Result<WorkLease, ContractError> {
        if ttl_secs == 0 {
            return Err(ContractError::InvalidLeaseTtl { ttl_secs });
        }
        let _ = self.verify_active_lease_for(holder, fence, "renewed", now)?;
        let expires_at = now
            .checked_add(ttl_secs)
            .ok_or(ContractError::TimestampOverflow {
                base: now,
                delta: ttl_secs,
            })?;
        match &mut self.state {
            WorkState::Leased { lease } | WorkState::Working { lease, .. } => {
                lease.heartbeat_at = now;
                lease.expires_at = expires_at;
                self.updated_at = now;
                Ok(lease.clone())
            }
            other => Err(ContractError::InvalidTransition {
                work_id: self.id.clone(),
                from: other.name(),
                to: "renewed",
            }),
        }
    }

    /// Transitions `Leased -> Working` under an active fenced lease.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] if the lease check fails or the state is not `Leased`.
    pub fn start_work(
        &mut self,
        holder: &AgentId,
        fence: FenceToken,
        now: u64,
    ) -> Result<(), ContractError> {
        let lease = self
            .verify_active_lease_for(holder, fence, "working", now)?
            .clone();
        let next = WorkState::Working {
            lease,
            started_at: now,
        };
        check_transition(&self.id, &self.state, &next)?;
        self.state = next;
        self.updated_at = now;
        Ok(())
    }

    /// Transitions `Working -> WaitingChild` under an active fenced lease.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] if `children` is empty, the lease check fails, or the state is
    /// not `Working`.
    pub fn wait_for_children(
        &mut self,
        holder: &AgentId,
        fence: FenceToken,
        children: BTreeSet<WorkId>,
        now: u64,
    ) -> Result<(), ContractError> {
        let _ = self.verify_active_lease_for(holder, fence, "waiting_child", now)?;
        if children.is_empty() {
            return Err(ContractError::EmptyChildren);
        }
        let next = WorkState::WaitingChild {
            children,
            since: now,
        };
        check_transition(&self.id, &self.state, &next)?;
        self.state = next;
        self.updated_at = now;
        Ok(())
    }

    /// Moves `WaitingChild -> Pending` once children have settled or attention is required.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] if the state is not `WaitingChild` or `now` regresses.
    pub fn resume_from_children(&mut self, now: u64) -> Result<(), ContractError> {
        self.ensure_not_regressed(now)?;
        if !matches!(self.state, WorkState::WaitingChild { .. }) {
            return if self.is_terminal() {
                Err(ContractError::TerminalState {
                    work_id: self.id.clone(),
                    state: self.state.name(),
                })
            } else {
                Err(ContractError::InvalidTransition {
                    work_id: self.id.clone(),
                    from: self.state.name(),
                    to: "pending",
                })
            };
        }
        self.state = WorkState::Pending;
        self.updated_at = now;
        Ok(())
    }

    /// Transitions `Leased | Working -> Escalated` under an active fenced lease.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] if the lease check fails or `reason` is blank.
    pub fn escalate(
        &mut self,
        holder: &AgentId,
        fence: FenceToken,
        target: Principal,
        reason: impl Into<String>,
        now: u64,
    ) -> Result<(), ContractError> {
        let _ = self.verify_active_lease_for(holder, fence, "escalated", now)?;
        let reason = Self::validate_reason(reason)?;
        let next = WorkState::Escalated {
            escalated_to: target,
            reason,
            since: now,
        };
        check_transition(&self.id, &self.state, &next)?;
        self.state = next;
        self.updated_at = now;
        Ok(())
    }

    /// Transitions unleased `Pending | WaitingChild -> Escalated`.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] if leased, terminal, `reason` is blank, or `now` regresses.
    pub fn escalate_unleased(
        &mut self,
        target: Principal,
        reason: impl Into<String>,
        now: u64,
    ) -> Result<(), ContractError> {
        self.check_unleased_writable(now)?;
        let reason = Self::validate_reason(reason)?;
        let next = WorkState::Escalated {
            escalated_to: target,
            reason,
            since: now,
        };
        check_transition(&self.id, &self.state, &next)?;
        self.state = next;
        self.updated_at = now;
        Ok(())
    }

    /// Moves `Escalated -> Pending` after the supervisor or human responds.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] if the state is not `Escalated` or `now` regresses.
    pub fn resolve_escalation(&mut self, now: u64) -> Result<(), ContractError> {
        self.ensure_not_regressed(now)?;
        if !matches!(self.state, WorkState::Escalated { .. }) {
            return if self.is_terminal() {
                Err(ContractError::TerminalState {
                    work_id: self.id.clone(),
                    state: self.state.name(),
                })
            } else {
                Err(ContractError::InvalidTransition {
                    work_id: self.id.clone(),
                    from: self.state.name(),
                    to: "pending",
                })
            };
        }
        self.state = WorkState::Pending;
        self.updated_at = now;
        Ok(())
    }

    /// Transitions `Working -> Done` irreversibly under an active fenced lease.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] if the lease check fails or the state is not `Working`.
    pub fn complete(
        &mut self,
        holder: &AgentId,
        fence: FenceToken,
        verified: bool,
        now: u64,
    ) -> Result<(), ContractError> {
        let _ = self.verify_active_lease_for(holder, fence, "done", now)?;
        let next = WorkState::Done {
            completed_at: now,
            verified,
        };
        check_transition(&self.id, &self.state, &next)?;
        self.state = next;
        self.updated_at = now;
        Ok(())
    }

    /// Transitions `Leased | Working -> Failed` irreversibly under an active fenced lease.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] if the lease check fails or `reason` is blank.
    pub fn fail(
        &mut self,
        holder: &AgentId,
        fence: FenceToken,
        reason: impl Into<String>,
        now: u64,
    ) -> Result<(), ContractError> {
        let _ = self.verify_active_lease_for(holder, fence, "failed", now)?;
        let reason = Self::validate_reason(reason)?;
        let next = WorkState::Failed {
            failed_at: now,
            reason,
        };
        check_transition(&self.id, &self.state, &next)?;
        self.state = next;
        self.updated_at = now;
        Ok(())
    }

    /// Transitions unleased `WaitingChild | Escalated -> Failed` irreversibly.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] if leased, terminal, `Pending`, `reason` is blank, or `now`
    /// regresses.
    pub fn fail_unleased(
        &mut self,
        reason: impl Into<String>,
        now: u64,
    ) -> Result<(), ContractError> {
        self.check_unleased_writable(now)?;
        let reason = Self::validate_reason(reason)?;
        let next = WorkState::Failed {
            failed_at: now,
            reason,
        };
        check_transition(&self.id, &self.state, &next)?;
        self.state = next;
        self.updated_at = now;
        Ok(())
    }

    /// Transitions `Leased | Working -> Canceled` irreversibly under an active fenced lease.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] if the lease check fails or `reason` is blank.
    pub fn cancel(
        &mut self,
        holder: &AgentId,
        fence: FenceToken,
        reason: impl Into<String>,
        now: u64,
    ) -> Result<(), ContractError> {
        let _ = self.verify_active_lease_for(holder, fence, "canceled", now)?;
        let reason = Self::validate_reason(reason)?;
        let next = WorkState::Canceled {
            canceled_at: now,
            reason,
        };
        check_transition(&self.id, &self.state, &next)?;
        self.state = next;
        self.updated_at = now;
        Ok(())
    }

    /// Transitions unleased `Pending | WaitingChild | Escalated -> Canceled` irreversibly.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] if leased, terminal, `reason` is blank, or `now` regresses.
    pub fn cancel_unleased(
        &mut self,
        reason: impl Into<String>,
        now: u64,
    ) -> Result<(), ContractError> {
        self.check_unleased_writable(now)?;
        let reason = Self::validate_reason(reason)?;
        let next = WorkState::Canceled {
            canceled_at: now,
            reason,
        };
        check_transition(&self.id, &self.state, &next)?;
        self.state = next;
        self.updated_at = now;
        Ok(())
    }

    /// Voluntarily releases an active lease back to [`WorkState::Pending`].
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] if the caller lacks the current non-expired lease fence.
    pub fn release_lease(
        &mut self,
        holder: &AgentId,
        fence: FenceToken,
        now: u64,
    ) -> Result<(), ContractError> {
        let _ = self.verify_active_lease_for(holder, fence, "pending", now)?;
        check_transition(&self.id, &self.state, &WorkState::Pending)?;
        self.state = WorkState::Pending;
        self.updated_at = now;
        Ok(())
    }

    /// Reclaims an expired lease back to [`WorkState::Pending`] without resetting `current_fence`.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError`] if the contract is not leased, the lease is still active, or
    /// `now` regressed.
    pub fn reclaim_expired(&mut self, now: u64) -> Result<AgentId, ContractError> {
        let lease = self
            .state
            .lease()
            .ok_or_else(|| ContractError::InvalidTransition {
                work_id: self.id.clone(),
                from: self.state.name(),
                to: "pending",
            })?;
        self.ensure_not_regressed(now)?;
        if !lease.is_expired(now) {
            return Err(ContractError::LeaseStillActive {
                work_id: self.id.clone(),
                expires_at: lease.expires_at,
                now,
            });
        }
        let expired_holder = lease.holder.clone();
        self.state = WorkState::Pending;
        self.updated_at = now;
        Ok(expired_holder)
    }
}
