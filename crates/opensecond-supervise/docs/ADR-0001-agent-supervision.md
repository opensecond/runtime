# ADR-0001: Standalone Zero-I/O Agent Supervision Core

## Context

Multi-agent workspaces need a shared accountability model covering work lifecycles, reporting trees, parent-to-child budgets, escalation routing, stall watchdogs, and calm UI placement. Embedding those rules inside database queries, background loops, or UI components causes drift between desktop, mobile, and server enforcement.

## Decision

Implement `opensecond-supervise` as a standalone zero-I/O library depending only on `serde` and `thiserror`:

1. **No database or runtime coupling:** every transition and scan accepts plain values and an explicit `now: u64` timestamp.
2. **Standalone fencing token:** `WorkContract` models monotonic `FenceToken` leases directly rather than depending on another workspace crate, keeping the dependency graph flat and minimal.
3. **Pure policy outputs:** escalation routing (`EscalationRoute`), watchdog scanning (`WatchdogReport`), and visibility placement (`VisibilityDecision`) return serializable structs rather than emitting side effects.
4. **Integer-only budget math:** percentages use `u128` cross-multiplication so boundary cases like `80%` and `100%` are deterministic across platforms.

## Consequences

- Hosts must wrap state updates in atomic transactions and dispatch notifications produced by `route_escalation` and `scan_subtrees`.
- Every invariant is testable offline via deterministic unit tests and `proptest` state-sequence properties.
- Cross-surface consistency (desktop, mobile, server) comes from evaluating the same pure policy functions.
