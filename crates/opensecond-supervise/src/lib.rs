//! # `opensecond-supervise`
//!
//! **Zero-I/O agent supervision**: a 7-state fenced work contract lifecycle, cycle-free
//! `reports_to` supervision trees bounded by depth, parent-to-child budget slicing with exact
//! soft/hard brakes, 1-hop escalation routing, subtree-at-rest watchdogs, and a calm-by-default
//! visibility policy.
//!
//! All evaluation is pure, deterministic, and parameterized by an explicit `now: u64` timestamp
//! (Unix seconds). The crate opens no sockets, reads no clock, touches no database, and holds no
//! global state.
//!
//! ```
//! use std::collections::BTreeMap;
//! use opensecond_supervise::{
//!     AgentId, AgentNode, BrakeDecision, BrakeThresholds, BudgetLimits, BudgetUsage,
//!     EscalationTrigger, Principal, RoleTier, SupervisionTree, Surface, WatchdogConfig,
//!     WorkBudget, WorkContract, WorkId, agent_surface, contract_surface, route_escalation,
//!     scan_subtrees,
//! };
//!
//! let human = Principal::human("owner")?;
//! let lead_id = AgentId::new("eng-lead")?;
//! let worker_id = AgentId::new("qa-bot")?;
//!
//! let mut tree = SupervisionTree::new();
//! tree.add_agent(AgentNode::new(lead_id.clone(), human.clone(), RoleTier::Lead))?;
//! tree.add_agent(AgentNode::new(
//!     worker_id.clone(),
//!     Principal::Agent(lead_id.clone()),
//!     RoleTier::Specialist,
//! ))?;
//!
//! // Direct reports live on HomeDirect; specialists stay tucked in the lead's TeamDrawer.
//! assert_eq!(agent_surface(&tree, &lead_id, false)?.surface, Surface::HomeDirect);
//! assert_eq!(agent_surface(&tree, &worker_id, false)?.surface, Surface::TeamDrawer);
//!
//! // Slice a child budget out of a parent budget and trip the 80% soft warning.
//! let mut parent_budget = WorkBudget::new(BudgetLimits {
//!     max_tokens: 1_000,
//!     max_cost_cents: 500,
//!     max_turns: 20,
//!     max_duration_secs: 600,
//! });
//! let mut child_budget = parent_budget.slice_for_child(BudgetLimits {
//!     max_tokens: 500,
//!     max_cost_cents: 200,
//!     max_turns: 10,
//!     max_duration_secs: 300,
//! })?;
//! let brake = child_budget.record_usage(
//!     BudgetUsage { tokens: 400, cost_cents: 50, turns: 3, duration_secs: 60 },
//!     &BrakeThresholds::default(),
//! )?;
//! assert!(matches!(brake, BrakeDecision::SoftWarn { threshold_pct: 80, .. }));
//!
//! // Child blockers wake the direct Lead (1 hop) without interrupting the human.
//! let mut child = WorkContract::new_child(
//!     WorkId::new("work:qa-check")?,
//!     WorkId::new("work:release")?,
//!     Principal::Agent(worker_id.clone()),
//!     Principal::Agent(lead_id.clone()),
//!     1_000,
//! );
//! let lease = child.acquire_lease(worker_id.clone(), 30, 1_000)?;
//! child.start_work(&worker_id, lease.fence, 1_002)?;
//! let route = route_escalation(
//!     &tree,
//!     &child,
//!     EscalationTrigger::Blocked { summary: "waiting on fixture".to_owned() },
//! )?;
//! assert!(!route.wakes_human);
//! assert_eq!(route.target, Principal::Agent(lead_id));
//! assert_eq!(contract_surface(&tree, &child)?.surface, Surface::TeamDrawer);
//!
//! // Expired leases show up in the pure watchdog scan.
//! let mut contracts = BTreeMap::new();
//! contracts.insert(child.id.clone(), child);
//! let report = scan_subtrees(&tree, &contracts, &WatchdogConfig::default(), 1_050);
//! assert!(!report.is_healthy());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Reading tour
//!
//! Read the modules in order from shared types up to policy evaluation:
//!
//! 1. [`error`]: typed error enums for IDs, contracts, supervision trees, and budgets.
//! 2. [`types`]: validated [`WorkId`], [`AgentId`], [`HumanId`], [`Principal`], [`FenceToken`],
//!    [`RoleTier`], and [`VisibilityOverride`].
//! 3. [`contract`]: 7-state [`WorkState`], [`WorkLease`], [`WorkContract`], and fencing checks.
//! 4. [`tree`]: cycle-free, depth-bounded [`SupervisionTree`] and [`AgentNode`].
//! 5. [`budget`]: [`BudgetLimits`], [`BudgetUsage`], [`BrakeThresholds`], [`BrakeDecision`], and
//!    [`WorkBudget`] slicing/settlement.
//! 6. [`escalation`]: 1-hop [`route_escalation`] with human-only safety-floor bypass.
//! 7. [`watchdog`]: pure [`scan_subtrees`] anomaly and subtree-at-rest detector.
//! 8. [`visibility`]: calm-by-default [`agent_surface`] and [`contract_surface`] decisions.
//!
//! Then run `cargo run -p opensecond-supervise --example walkthrough`, and read
//! `docs/CONCEPTS.md` and `docs/ADR-0001-agent-supervision.md`.
//!
//! # What it doesn't do
//!
//! - **Zero I/O, zero ambient clock, zero RNG, zero global state.** Callers pass `now: u64` and
//!   persist contracts, trees, and budgets in their own store.
//! - **No scheduler, queue, or UI framework.** The crate emits pure decisions (`EscalationRoute`,
//!   `WatchdogReport`, `VisibilityDecision`); hosts execute notifications, retries, and rendering.
//! - **No coupling to a specific durability crate.** Fencing tokens follow the same monotonic
//!   lease discipline without depending on any database or sibling workspace crate.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod budget;
pub mod contract;
pub mod error;
pub mod escalation;
pub mod tree;
pub mod types;
pub mod visibility;
pub mod watchdog;

pub use budget::{
    BrakeDecision, BrakeThresholds, BudgetDimension, BudgetLimits, BudgetUsage,
    DEFAULT_HARD_BRAKE_PCT, DEFAULT_SOFT_WARN_PCT, DimensionBreach, WorkBudget,
};
pub use contract::{WorkContract, WorkLease, WorkState, can_transition, check_transition};
pub use error::{BudgetError, ContractError, IdError, SuperviseError, TreeError};
pub use escalation::{EscalationRoute, EscalationTrigger, route_escalation};
pub use tree::{AgentNode, DEFAULT_MAX_DEPTH, SupervisionTree};
pub use types::{
    AgentId, FenceToken, HumanId, ID_MAX_LEN, Principal, RoleTier, VisibilityOverride, WorkId,
};
pub use visibility::{
    Surface, VisibilityDecision, VisibilityReason, agent_surface, contract_surface,
};
pub use watchdog::{
    DEFAULT_PENDING_STALL_SECS, DEFAULT_WAITING_CHILD_GRACE_SECS, WatchdogConfig, WatchdogFinding,
    WatchdogReport, scan_subtrees,
};

/// Compiles and runs the code examples inside `README.md`.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
