//! 1-hop escalation router waking a contract's direct supervisor first and reserving human
//! interrupts for lead escalations or non-bypassable safety-floor triggers.

use serde::{Deserialize, Serialize};

use crate::budget::BudgetDimension;
use crate::contract::{WorkContract, WorkState};
use crate::error::{SuperviseError, TreeError};
use crate::tree::SupervisionTree;
use crate::types::{AgentId, Principal};

/// Event requiring supervisor attention on a [`WorkContract`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EscalationTrigger {
    /// Contract hit a blocker requiring guidance or unblocking.
    Blocked {
        /// Concise blocker summary.
        summary: String,
    },
    /// Spend crossed the soft-warning percentage threshold.
    BudgetSoftWarn {
        /// Dimension that crossed the warning mark.
        dimension: BudgetDimension,
        /// Units consumed so far.
        used: u64,
        /// Configured ceiling.
        limit: u64,
    },
    /// Spend crossed the hard-brake percentage threshold.
    BudgetHardBrake {
        /// Dimension that hit the hard limit.
        dimension: BudgetDimension,
        /// Units consumed so far.
        used: u64,
        /// Configured ceiling.
        limit: u64,
    },
    /// Watchdog detected a stalled subtree or expired lease.
    WatchdogStall {
        /// Concise stall summary.
        summary: String,
    },
    /// A lead agent explicitly escalated one hop upward.
    LeadEscalated {
        /// Summary of why the lead escalated.
        summary: String,
    },
    /// Non-bypassable safety-floor rule requiring human root authority.
    SafetyFloor {
        /// Policy rule name that triggered human review.
        policy_rule: String,
    },
}

/// Pure routing decision produced by [`route_escalation`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationRoute {
    /// Principal woken by this escalation.
    pub target: Principal,
    /// Number of upward supervision hops traversed (`0` if already at human root).
    pub hops: usize,
    /// `true` iff `target` is a [`Principal::Human`].
    pub wakes_human: bool,
    /// Intermediate lead agents bypassed when a [`EscalationTrigger::SafetyFloor`] fires.
    pub bypassed_leads: Vec<AgentId>,
    /// Attribution chain ordered from `[contract.owner, ..., target]`.
    pub lineage: Vec<Principal>,
    /// Original trigger carried forward.
    pub trigger: EscalationTrigger,
}

/// Routes `trigger` 1 hop to the direct supervisor, or straight to the human root on
/// [`EscalationTrigger::SafetyFloor`].
///
/// # Errors
///
/// Returns [`SuperviseError::Tree`] if a referenced agent supervisor is absent from `tree` or
/// ancestor resolution fails.
pub fn route_escalation(
    tree: &SupervisionTree,
    contract: &WorkContract,
    trigger: EscalationTrigger,
) -> Result<EscalationRoute, SuperviseError> {
    match &trigger {
        EscalationTrigger::SafetyFloor { .. } => route_safety_floor(tree, contract, trigger),
        EscalationTrigger::LeadEscalated { .. } => route_lead_escalated(tree, contract, trigger),
        EscalationTrigger::Blocked { .. }
        | EscalationTrigger::BudgetSoftWarn { .. }
        | EscalationTrigger::BudgetHardBrake { .. }
        | EscalationTrigger::WatchdogStall { .. } => {
            route_direct_supervisor(tree, contract, trigger)
        }
    }
}

fn route_safety_floor(
    tree: &SupervisionTree,
    contract: &WorkContract,
    trigger: EscalationTrigger,
) -> Result<EscalationRoute, SuperviseError> {
    let Principal::Agent(owner_agent) = &contract.owner else {
        let target = if contract.supervisor.is_human() {
            contract.supervisor.clone()
        } else {
            contract.owner.clone()
        };
        let lineage = if target == contract.owner {
            vec![contract.owner.clone()]
        } else {
            vec![contract.owner.clone(), target.clone()]
        };
        let hops = usize::from(target != contract.owner);
        return Ok(EscalationRoute {
            target,
            hops,
            wakes_human: true,
            bypassed_leads: Vec::new(),
            lineage,
            trigger,
        });
    };
    let ancestors = tree.ancestors(owner_agent)?;
    let hops = ancestors.len();
    let bypassed_leads = ancestors
        .iter()
        .take(hops.saturating_sub(1))
        .filter_map(Principal::as_agent)
        .cloned()
        .collect();
    let target = ancestors.last().cloned().ok_or_else(|| {
        SuperviseError::Tree(TreeError::AgentNotFound {
            agent: owner_agent.clone(),
        })
    })?;
    let mut lineage = Vec::with_capacity(hops + 1);
    lineage.push(contract.owner.clone());
    lineage.extend(ancestors);
    Ok(EscalationRoute {
        target,
        hops,
        wakes_human: true,
        bypassed_leads,
        lineage,
        trigger,
    })
}

fn route_lead_escalated(
    tree: &SupervisionTree,
    contract: &WorkContract,
    trigger: EscalationTrigger,
) -> Result<EscalationRoute, SuperviseError> {
    let pivot = match &contract.state {
        WorkState::Escalated { escalated_to, .. } => escalated_to,
        _ => &contract.supervisor,
    };
    let mut lineage = vec![contract.owner.clone()];
    if pivot != &contract.owner {
        lineage.push(pivot.clone());
    }
    match pivot {
        Principal::Human(h) => Ok(EscalationRoute {
            target: Principal::Human(h.clone()),
            hops: usize::from(pivot != &contract.owner),
            wakes_human: true,
            bypassed_leads: Vec::new(),
            lineage,
            trigger,
        }),
        Principal::Agent(lead) => {
            let next =
                tree.supervisor_of(lead)
                    .cloned()
                    .ok_or_else(|| TreeError::AgentNotFound {
                        agent: lead.clone(),
                    })?;
            lineage.push(next.clone());
            Ok(EscalationRoute {
                wakes_human: next.is_human(),
                target: next,
                hops: 1,
                bypassed_leads: Vec::new(),
                lineage,
                trigger,
            })
        }
    }
}

fn route_direct_supervisor(
    tree: &SupervisionTree,
    contract: &WorkContract,
    trigger: EscalationTrigger,
) -> Result<EscalationRoute, SuperviseError> {
    if let Principal::Agent(sup_id) = &contract.supervisor
        && tree.get(sup_id).is_none()
    {
        return Err(SuperviseError::Tree(TreeError::AgentNotFound {
            agent: sup_id.clone(),
        }));
    }
    let lineage = if contract.supervisor == contract.owner {
        vec![contract.owner.clone()]
    } else {
        vec![contract.owner.clone(), contract.supervisor.clone()]
    };
    Ok(EscalationRoute {
        wakes_human: contract.supervisor.is_human(),
        target: contract.supervisor.clone(),
        hops: 1,
        bypassed_leads: Vec::new(),
        lineage,
        trigger,
    })
}
