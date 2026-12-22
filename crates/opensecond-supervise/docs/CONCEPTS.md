# Concepts & Invariants

`opensecond-supervise` captures the pure coordination rules for accountable multi-agent hierarchies without coupling to storage, networking, or UI frameworks.

## 1. Accountable Owner vs. Fenced Execution Lease

Every `WorkContract` separates **who is accountable** (`owner`, `supervisor`) from **who currently holds the execution lease** (`WorkLease { holder, fence, acquired_at, heartbeat_at, expires_at }`).

- `current_fence` starts at `FenceToken::ZERO` (`0`) and advances strictly by `+1` on every `acquire_lease`.
- Active mutations require `(holder == lease.holder, fence == current_fence)` and `acquired_at <= now < expires_at`.
- Stale fences (`fence < current_fence`) are checked **before** terminal-state checks so displaced writers always observe `ContractError::StaleFence`.
- Terminal states (`Done`, `Failed`, `Canceled`) permit no outgoing transitions.

## 2. Cycle-Free Supervision Tree

`SupervisionTree` stores `reports_to: Principal` edges with two structural invariants:

- **Human root invariant:** every agent's ancestor chain ends at a `Principal::Human`.
- **Bounded depth:** human roots sit at depth `0`, direct reports at depth `1`, and every agent (including descendants after `reparent`) satisfies `1 <= depth <= max_depth` (default `4`).

Cycles and self-reports are rejected on `add_agent`, `reparent`, and `from_nodes`.

## 3. Budget Conservation & Exact Brakes

Each `WorkBudget` tracks `limits`, `own_spent`, `settled_children_spent`, and `reserved_for_children`:

```text
remaining = limits - (own_spent + settled_children_spent + reserved_for_children)
```

`slice_for_child` succeeds only when every dimension satisfies `requested <= remaining`, keeping `self` untouched on failure. `settle_child` releases the child's reserved `limits` and adds its actual `total_spent()` to `settled_children_spent`, returning unused allowance to the parent.

Thresholds are evaluated with exact `u128` cross-multiplication (`used * 100 >= limit * pct`), avoiding floating-point rounding drift.

## 4. 1-Hop Escalation & Calm Visibility

- Routine blockers, soft/hard budget breaches, and watchdog stalls route **1 hop** to `contract.supervisor`.
- Lead agents stay in the middle layer; the human root is woken only when `contract.supervisor` is human, a lead escalates upward (`LeadEscalated`), or a non-bypassable `SafetyFloor` fires.
- Visibility placement keeps `HomeDirect` limited to direct reports and direct contracts, tucks specialists and `delegated_internal` child contracts inside `TeamDrawer`, and promotes human escalations to `NeedsYou` regardless of depth or `VisibilityOverride`.

## Where Guarantees Stop Holding

- **Persistence atomicity:** the host store must persist contract transitions, lease fence bumps, and budget reservations transactionally.
- **Clock monotonicity:** the crate detects regressions relative to stored timestamps, but cannot prevent a host from supplying skewed wall-clock values across processes.
- **Actual cost metering:** callers supply `BudgetUsage` deltas from provider telemetry; the crate enforces conservation and threshold math over the reported integers.
