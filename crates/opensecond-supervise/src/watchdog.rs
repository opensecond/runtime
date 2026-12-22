//! Subtree-at-rest watchdog detecting expired leases, stalled waits, and orphaned contracts.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::contract::{WorkContract, WorkState};
use crate::tree::SupervisionTree;
use crate::types::{AgentId, Principal, WorkId};

/// Default grace period (seconds) after the last child finishes before flagging `SubtreeAtRest`.
pub const DEFAULT_WAITING_CHILD_GRACE_SECS: u64 = 60;

/// Default delay (seconds) an unclaimed `Pending` child may sit before flagging `StalledSubtree`.
pub const DEFAULT_PENDING_STALL_SECS: u64 = 300;

/// Timing thresholds for [`scan_subtrees`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WatchdogConfig {
    /// Grace period after all children reach terminal states before waking the parent.
    pub waiting_child_grace_secs: u64,
    /// Duration after which an unclaimed `Pending` child marks its waiting parent as stalled.
    pub pending_stall_secs: u64,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            waiting_child_grace_secs: DEFAULT_WAITING_CHILD_GRACE_SECS,
            pending_stall_secs: DEFAULT_PENDING_STALL_SECS,
        }
    }
}

/// Actionable anomaly or wake condition observed by [`scan_subtrees`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WatchdogFinding {
    /// A leased or working contract has passed its lease `expires_at` timestamp.
    ExpiredLease {
        /// Contract whose lease expired.
        work_id: WorkId,
        /// Agent holding the expired lease.
        holder: AgentId,
        /// Lease expiration timestamp (Unix seconds).
        expires_at: u64,
        /// Whole seconds elapsed since expiration (`now - expires_at`).
        overdue_secs: u64,
        /// Direct supervisor to notify.
        supervisor: Principal,
    },
    /// Every awaited child of a `WaitingChild` parent is terminal and past the grace window.
    SubtreeAtRest {
        /// Waiting parent contract identifier.
        parent_id: WorkId,
        /// Accountable owner of the parent contract.
        owner: Principal,
        /// Direct supervisor of the parent contract.
        supervisor: Principal,
        /// Sorted child identifiers that reached terminal states.
        settled_children: Vec<WorkId>,
        /// `true` iff every settled child ended in [`WorkState::Done`].
        all_succeeded: bool,
    },
    /// A non-terminal child references a parent contract that is missing or already terminal.
    OrphanedChild {
        /// Orphaned child work identifier.
        work_id: WorkId,
        /// Referenced parent work identifier.
        parent_id: WorkId,
        /// Direct supervisor of the orphaned child.
        supervisor: Principal,
    },
    /// A `WaitingChild` parent awaits a child identifier missing from the contract map.
    MissingChildReference {
        /// Waiting parent work identifier.
        parent_id: WorkId,
        /// Absent child identifier.
        missing_child: WorkId,
        /// Direct supervisor of the parent contract.
        supervisor: Principal,
    },
    /// A non-terminal contract is owned by an agent absent from the [`SupervisionTree`].
    OrphanedOwner {
        /// Contract whose agent owner is missing.
        work_id: WorkId,
        /// Missing agent identifier.
        owner: AgentId,
        /// Direct supervisor of the contract.
        supervisor: Principal,
    },
    /// A `WaitingChild` parent has at least one child with an expired lease or stale `Pending`.
    StalledSubtree {
        /// Waiting parent work identifier.
        parent_id: WorkId,
        /// Sorted stalled child identifiers.
        stalled_children: Vec<WorkId>,
        /// Direct supervisor of the parent contract.
        supervisor: Principal,
    },
}

/// Deterministic report returned by [`scan_subtrees`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchdogReport {
    /// Findings ordered deterministically by `WorkId`.
    pub findings: Vec<WatchdogFinding>,
}

impl WatchdogReport {
    /// Returns `true` when no findings were emitted.
    pub fn is_healthy(&self) -> bool {
        self.findings.is_empty()
    }

    /// Returns `true` when there are no findings.
    pub fn is_empty(&self) -> bool {
        self.findings.is_empty()
    }

    /// Returns the number of findings recorded.
    pub fn len(&self) -> usize {
        self.findings.len()
    }
}

/// Scans `contracts` against `tree` at explicit timestamp `now` without mutating state.
pub fn scan_subtrees(
    tree: &SupervisionTree,
    contracts: &BTreeMap<WorkId, WorkContract>,
    config: &WatchdogConfig,
    now: u64,
) -> WatchdogReport {
    let mut findings = Vec::new();

    for contract in contracts.values() {
        if contract.is_terminal() {
            continue;
        }
        if let Principal::Agent(owner_id) = &contract.owner
            && tree.get(owner_id).is_none()
        {
            findings.push(WatchdogFinding::OrphanedOwner {
                work_id: contract.id.clone(),
                owner: owner_id.clone(),
                supervisor: contract.supervisor.clone(),
            });
        }
        if let Some(parent_id) = &contract.parent {
            let parent_orphaned = match contracts.get(parent_id) {
                None => true,
                Some(parent) => parent.is_terminal(),
            };
            if parent_orphaned {
                findings.push(WatchdogFinding::OrphanedChild {
                    work_id: contract.id.clone(),
                    parent_id: parent_id.clone(),
                    supervisor: contract.supervisor.clone(),
                });
            }
        }
        if let Some(lease) = contract.lease()
            && lease.is_expired(now)
        {
            findings.push(WatchdogFinding::ExpiredLease {
                work_id: contract.id.clone(),
                holder: lease.holder.clone(),
                expires_at: lease.expires_at,
                overdue_secs: now.saturating_sub(lease.expires_at),
                supervisor: contract.supervisor.clone(),
            });
        }
        if let WorkState::WaitingChild { children, since } = &contract.state {
            scan_waiting_parent(
                contract,
                children,
                *since,
                contracts,
                config,
                now,
                &mut findings,
            );
        }
    }

    WatchdogReport { findings }
}

fn scan_waiting_parent(
    parent: &WorkContract,
    children: &std::collections::BTreeSet<WorkId>,
    since: u64,
    contracts: &BTreeMap<WorkId, WorkContract>,
    config: &WatchdogConfig,
    now: u64,
    findings: &mut Vec<WatchdogFinding>,
) {
    let mut missing = false;
    let mut all_terminal = true;
    let mut all_succeeded = true;
    let mut last_done = since;
    let mut settled = Vec::new();
    let mut stalled = Vec::new();

    for child_id in children {
        let Some(child) = contracts.get(child_id) else {
            missing = true;
            all_terminal = false;
            findings.push(WatchdogFinding::MissingChildReference {
                parent_id: parent.id.clone(),
                missing_child: child_id.clone(),
                supervisor: parent.supervisor.clone(),
            });
            continue;
        };
        if child.is_terminal() {
            settled.push(child_id.clone());
            last_done = last_done.max(child.updated_at);
            if !matches!(child.state, WorkState::Done { .. }) {
                all_succeeded = false;
            }
        } else {
            all_terminal = false;
            let lease_expired = child.lease().is_some_and(|lease| lease.is_expired(now));
            let pending_stalled = matches!(child.state, WorkState::Pending)
                && now >= child.updated_at.saturating_add(config.pending_stall_secs);
            if lease_expired || pending_stalled {
                stalled.push(child_id.clone());
            }
        }
    }

    if !missing && all_terminal && !settled.is_empty() {
        let grace_at = last_done.saturating_add(config.waiting_child_grace_secs);
        if now >= grace_at {
            findings.push(WatchdogFinding::SubtreeAtRest {
                parent_id: parent.id.clone(),
                owner: parent.owner.clone(),
                supervisor: parent.supervisor.clone(),
                settled_children: settled,
                all_succeeded,
            });
        }
    } else if !stalled.is_empty() {
        findings.push(WatchdogFinding::StalledSubtree {
            parent_id: parent.id.clone(),
            stalled_children: stalled,
            supervisor: parent.supervisor.clone(),
        });
    }
}
