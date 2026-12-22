//! Calm-by-default UI placement policy separating human interrupts, direct reports, and
//! specialist team drawers.

use serde::{Deserialize, Serialize};

use crate::contract::{WorkContract, WorkState};
use crate::error::SuperviseError;
use crate::tree::SupervisionTree;
use crate::types::{AgentId, Principal, VisibilityOverride};

/// Target UI surface for an agent or work contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Surface {
    /// Interrupts the top Needs-You banner (human escalations only).
    NeedsYou,
    /// Shown directly on the calm home list (direct reports and direct contracts).
    HomeDirect,
    /// Tucked inside the owning branch lead's team drawer.
    TeamDrawer,
}

/// Structured rationale behind a [`VisibilityDecision`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilityReason {
    /// Escalated directly to a human root principal.
    HumanEscalation,
    /// Agent reports directly to a human root.
    DirectReport,
    /// Explicit [`VisibilityOverride::Pinned`] override kept the agent on home.
    PinnedOverride,
    /// Explicit [`VisibilityOverride::Hidden`] override tucked the agent into its drawer.
    HiddenOverride,
    /// Specialist reporting under another agent stays inside that branch's drawer.
    SpecialistUnderLead,
    /// Top-level contract involving a human owner or supervisor.
    DirectContract,
    /// Delegated internal child contract stays tucked inside the lead's drawer.
    DelegatedInternal,
}

/// Pure placement decision plus attribution lineage for an agent or contract.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisibilityDecision {
    /// Surface where the item should appear.
    pub surface: Surface,
    /// Rule that selected `surface`.
    pub reason: VisibilityReason,
    /// Ordered principal lineage from subject up to its human root.
    pub lineage: Vec<Principal>,
    /// Branch lead whose team drawer hosts the item, when applicable.
    pub drawer_lead: Option<AgentId>,
}

/// Computes the calm-by-default [`Surface`] for a registered `agent`.
///
/// Any active human escalation bubbles the agent straight to [`Surface::NeedsYou`] regardless of
/// depth or [`VisibilityOverride`].
///
/// # Errors
///
/// Returns [`SuperviseError::Tree`] if `agent` is absent from `tree` or ancestor resolution fails.
pub fn agent_surface(
    tree: &SupervisionTree,
    agent: &AgentId,
    has_human_escalation: bool,
) -> Result<VisibilityDecision, SuperviseError> {
    let node = tree
        .get(agent)
        .ok_or_else(|| crate::error::TreeError::AgentNotFound {
            agent: agent.clone(),
        })?;
    let ancestors = tree.ancestors(agent)?;
    let top_lead = tree.top_lead_for(agent)?;
    let mut lineage = Vec::with_capacity(ancestors.len() + 1);
    lineage.push(Principal::Agent(agent.clone()));
    lineage.extend(ancestors);

    if has_human_escalation {
        return Ok(VisibilityDecision {
            surface: Surface::NeedsYou,
            reason: VisibilityReason::HumanEscalation,
            lineage,
            drawer_lead: Some(top_lead),
        });
    }

    let (surface, reason, drawer_lead) = match node.visibility_override {
        VisibilityOverride::Pinned => (Surface::HomeDirect, VisibilityReason::PinnedOverride, None),
        VisibilityOverride::Hidden => (
            Surface::TeamDrawer,
            VisibilityReason::HiddenOverride,
            Some(top_lead),
        ),
        VisibilityOverride::Auto => {
            if node.reports_to.is_human() {
                (Surface::HomeDirect, VisibilityReason::DirectReport, None)
            } else {
                (
                    Surface::TeamDrawer,
                    VisibilityReason::SpecialistUnderLead,
                    Some(top_lead),
                )
            }
        }
    };

    Ok(VisibilityDecision {
        surface,
        reason,
        lineage,
        drawer_lead,
    })
}

/// Computes the calm-by-default [`Surface`] for a [`WorkContract`].
///
/// Human escalations always surface in [`Surface::NeedsYou`]. Non-human-escalated internal
/// delegations remain tucked inside [`Surface::TeamDrawer`].
///
/// # Errors
///
/// Returns [`SuperviseError::Tree`] if resolving an agent owner or supervisor fails.
pub fn contract_surface(
    tree: &SupervisionTree,
    contract: &WorkContract,
) -> Result<VisibilityDecision, SuperviseError> {
    let (lineage, drawer_lead) = match &contract.owner {
        Principal::Agent(owner_id) => {
            let ancestors = tree.ancestors(owner_id)?;
            let top_lead = tree.top_lead_for(owner_id)?;
            let mut chain = Vec::with_capacity(ancestors.len() + 1);
            chain.push(Principal::Agent(owner_id.clone()));
            chain.extend(ancestors);
            (chain, Some(top_lead))
        }
        Principal::Human(_) => {
            let lead = match &contract.supervisor {
                Principal::Agent(sup_id) => Some(tree.top_lead_for(sup_id)?),
                Principal::Human(_) => None,
            };
            (vec![contract.owner.clone()], lead)
        }
    };

    let (surface, reason) = match &contract.state {
        WorkState::Escalated {
            escalated_to: Principal::Human(_),
            ..
        } => (Surface::NeedsYou, VisibilityReason::HumanEscalation),
        _ if contract.delegated_internal => {
            (Surface::TeamDrawer, VisibilityReason::DelegatedInternal)
        }
        _ if contract.supervisor.is_human() || contract.owner.is_human() => {
            (Surface::HomeDirect, VisibilityReason::DirectContract)
        }
        _ => (Surface::TeamDrawer, VisibilityReason::SpecialistUnderLead),
    };

    Ok(VisibilityDecision {
        surface,
        reason,
        lineage,
        drawer_lead,
    })
}
