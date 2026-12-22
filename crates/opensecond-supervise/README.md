# `opensecond-supervise`

**Zero-I/O agent supervision.** A 7-state fenced work contract lifecycle, cycle-free `reports_to` supervision trees bounded by depth, parent-to-child budget slicing with exact soft/hard brakes, 1-hop escalation routing, subtree-at-rest watchdogs, and a calm-by-default visibility policy.

## Input -> what happens -> output

When teams of agents delegate work beneath one another, flat rosters and human-only escalation paths quickly flood the human owner with internal noise, while unguarded child runs can oversubscribe budgets, form reporting cycles, or stall silently behind expired leases.

- **Input.** A [`SupervisionTree`](src/tree.rs) rooted at human principals, [`WorkContract`](src/contract.rs) records with explicit `owner` and `supervisor`, [`WorkBudget`](src/budget.rs) envelopes, [`EscalationTrigger`](src/escalation.rs) events, and an explicit timestamp `now: u64`.
- **What happens.**
  - Every lease acquisition increments `current_fence` monotonically; displaced holders always hit `ContractError::StaleFence`, and terminal states (`Done`, `Failed`, `Canceled`) are strictly irreversible.
  - `SupervisionTree` rejects self-reports, cycles, unknown supervisors, and any `add_agent` or subtree `reparent` exceeding `max_depth` (default `4`).
  - `WorkBudget::slice_for_child` reserves from unspent, unreserved parent allowance atomically; exact `u128` percentage math evaluates `Ok` / `SoftWarn(80%)` / `HardBrake(100%)`.
  - `route_escalation` wakes the direct supervisor first (1 hop) and bypasses leads straight to the human root only on `SafetyFloor` (or when a lead escalates upward).
  - `scan_subtrees` detects expired leases, stalled waits, orphaned children/owners, missing child references, and settled `SubtreeAtRest` parents.
  - `agent_surface` / `contract_surface` place direct reports on `HomeDirect`, internal delegations and specialists in `TeamDrawer`, and human escalations in `NeedsYou`.
- **Output.** Pure, deterministic, `serde`-serializable decisions and typed errors with zero I/O, zero ambient clock, and zero database coupling.

## Use it

```rust
use std::collections::BTreeMap;
use opensecond_supervise::{
    AgentId, AgentNode, BrakeDecision, BrakeThresholds, BudgetLimits, BudgetUsage,
    EscalationTrigger, Principal, RoleTier, SupervisionTree, Surface, WatchdogConfig,
    WorkBudget, WorkContract, WorkId, agent_surface, contract_surface, route_escalation,
    scan_subtrees,
};

let human = Principal::human("owner")?;
let lead_id = AgentId::new("eng-lead")?;
let worker_id = AgentId::new("qa-bot")?;

let mut tree = SupervisionTree::new();
tree.add_agent(AgentNode::new(lead_id.clone(), human, RoleTier::Lead))?;
tree.add_agent(AgentNode::new(
    worker_id.clone(),
    Principal::Agent(lead_id.clone()),
    RoleTier::Specialist,
))?;

assert_eq!(agent_surface(&tree, &lead_id, false)?.surface, Surface::HomeDirect);
assert_eq!(agent_surface(&tree, &worker_id, false)?.surface, Surface::TeamDrawer);

let mut parent_budget = WorkBudget::new(BudgetLimits {
    max_tokens: 1_000,
    max_cost_cents: 500,
    max_turns: 20,
    max_duration_secs: 600,
});
let mut child_budget = parent_budget.slice_for_child(BudgetLimits {
    max_tokens: 500,
    max_cost_cents: 200,
    max_turns: 10,
    max_duration_secs: 300,
})?;
assert!(matches!(
    child_budget.record_usage(
        BudgetUsage { tokens: 400, cost_cents: 50, turns: 3, duration_secs: 60 },
        &BrakeThresholds::default(),
    )?,
    BrakeDecision::SoftWarn { threshold_pct: 80, .. }
));

let mut child = WorkContract::new_child(
    WorkId::new("work:qa-check")?,
    WorkId::new("work:release")?,
    Principal::Agent(worker_id.clone()),
    Principal::Agent(lead_id.clone()),
    1_000,
);
let lease = child.acquire_lease(worker_id.clone(), 30, 1_000)?;
child.start_work(&worker_id, lease.fence, 1_002)?;

let route = route_escalation(
    &tree,
    &child,
    EscalationTrigger::Blocked { summary: "waiting on fixture".to_owned() },
)?;
assert!(!route.wakes_human);
assert_eq!(route.target, Principal::Agent(lead_id));
assert_eq!(contract_surface(&tree, &child)?.surface, Surface::TeamDrawer);

let contracts = BTreeMap::from([(child.id.clone(), child)]);
assert!(!scan_subtrees(&tree, &contracts, &WatchdogConfig::default(), 1_050).is_healthy());
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Module map

| Step | File | What it holds |
| --- | --- | --- |
| 1 | [`src/error.rs`](src/error.rs) | Typed errors for IDs, contracts, trees, and budgets |
| 2 | [`src/types.rs`](src/types.rs) | Validated IDs (`WorkId`, `AgentId`, `HumanId`), `Principal`, `FenceToken`, `RoleTier`, `VisibilityOverride` |
| 3 | [`src/contract.rs`](src/contract.rs) | 7-state `WorkState`, `WorkLease`, `WorkContract`, fencing checks, and transition helpers |
| 4 | [`src/tree.rs`](src/tree.rs) | Cycle-free, depth-bounded `SupervisionTree` rooted at human principals |
| 5 | [`src/budget.rs`](src/budget.rs) | `WorkBudget` slicing/settlement and exact integer `SoftWarn` / `HardBrake` evaluation |
| 6 | [`src/escalation.rs`](src/escalation.rs) | 1-hop `route_escalation` waking direct supervisors first and human roots on `SafetyFloor` |
| 7 | [`src/watchdog.rs`](src/watchdog.rs) | Pure `scan_subtrees` detector for expired leases, stalls, orphans, and settled subtrees |
| 8 | [`src/visibility.rs`](src/visibility.rs) | Calm-by-default `agent_surface` and `contract_surface` placement policy |

Then read [`docs/CONCEPTS.md`](docs/CONCEPTS.md) for the formal invariants and limits, [`docs/ADR-0001-agent-supervision.md`](docs/ADR-0001-agent-supervision.md) for architectural rationale, and run [`examples/walkthrough.rs`](examples/walkthrough.rs) with `cargo run -p opensecond-supervise --example walkthrough`.

## What it doesn't do

- **Zero I/O, zero ambient clock, zero RNG, zero global state.** Persist snapshots and dispatch wakes outside the crate.
- **No database, network, or UI dependencies.** Depends only on `serde` and `thiserror`.
- **No sibling crate coupling.** Fencing semantics mirror durable execution leases using standalone value types.
