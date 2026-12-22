//! Typed error enums for identifiers, work contracts, supervision trees, budgets, and routing.

use crate::budget::BudgetDimension;
use crate::types::{AgentId, FenceToken, WorkId};

/// Why a string failed canonical identifier validation.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum IdError {
    /// The input string is empty.
    #[error("identifier must not be empty")]
    Empty,
    /// The input exceeds [`crate::ID_MAX_LEN`].
    #[error("identifier length {found} exceeds maximum {max} bytes")]
    TooLong {
        /// Maximum allowed byte length.
        max: usize,
        /// Observed byte length.
        found: usize,
    },
    /// The first byte is not an ASCII letter or digit.
    #[error("invalid leading character {ch:?}")]
    LeadingCharacter {
        /// Rejected leading character.
        ch: char,
    },
    /// A byte outside `[a-zA-Z0-9._:/-]` appeared.
    #[error("invalid character {ch:?} at byte {position}")]
    InvalidCharacter {
        /// Rejected character.
        ch: char,
        /// Zero-based UTF-8 byte offset.
        position: usize,
    },
    /// A control character appeared.
    #[error("control character U+{codepoint:04X} forbidden at byte {position}")]
    ControlCharacter {
        /// Unicode scalar value of the rejected control character.
        codepoint: u32,
        /// Zero-based UTF-8 byte offset.
        position: usize,
    },
    /// The identifier contains a `..` traversal segment.
    #[error("traversal segment `..` is forbidden")]
    TraversalForbidden,
}

/// Why a [`WorkContract`](crate::contract::WorkContract) transition or fencing check failed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum ContractError {
    /// The contract is already in an irreversible terminal state (`done`, `failed`, `canceled`).
    #[error("work `{work_id}` is in irreversible terminal state `{state}`")]
    TerminalState {
        /// Contract identifier.
        work_id: WorkId,
        /// Current terminal state name.
        state: &'static str,
    },
    /// The requested edge is not permitted by the 7-state work contract FSM.
    #[error("illegal transition for `{work_id}` from `{from}` to `{to}`")]
    InvalidTransition {
        /// Contract identifier.
        work_id: WorkId,
        /// Current state name.
        from: &'static str,
        /// Requested target state name.
        to: &'static str,
    },
    /// A presented fencing token does not match the contract's monotonic `current_fence`.
    #[error("stale fence {presented} for `{work_id}` (current fence is {current})")]
    StaleFence {
        /// Contract identifier.
        work_id: WorkId,
        /// Token presented by the caller.
        presented: FenceToken,
        /// Authoritative fence stored on the contract.
        current: FenceToken,
    },
    /// A zero token (`0`) was presented where an active lease fence (`>= 1`) is required.
    #[error("fencing token 0 is invalid for an active lease")]
    ZeroFence,
    /// Incrementing the fence token would overflow `u64::MAX`.
    #[error("fencing token overflow at {current}")]
    FenceOverflow {
        /// Fence value before overflow.
        current: FenceToken,
    },
    /// A different agent attempted to mutate a lease held by another agent.
    #[error("holder mismatch for `{work_id}`: active holder is `{expected}`, got `{presented}`")]
    HolderMismatch {
        /// Contract identifier.
        work_id: WorkId,
        /// Authoritative lease holder.
        expected: AgentId,
        /// Holder presented by the caller.
        presented: AgentId,
    },
    /// The active lease has expired at `now >= expires_at`.
    #[error("lease for `{work_id}` expired at {expires_at} (now={now})")]
    LeaseExpired {
        /// Contract identifier.
        work_id: WorkId,
        /// Expiration timestamp (Unix seconds).
        expires_at: u64,
        /// Caller-supplied timestamp (Unix seconds).
        now: u64,
    },
    /// Reclaiming or unleased-canceling was attempted while a lease is still active.
    #[error("lease for `{work_id}` is still active until {expires_at} (now={now})")]
    LeaseStillActive {
        /// Contract identifier.
        work_id: WorkId,
        /// Expiration timestamp (Unix seconds).
        expires_at: u64,
        /// Caller-supplied timestamp (Unix seconds).
        now: u64,
    },
    /// Caller supplied a timestamp earlier than a previously recorded timestamp.
    #[error("timestamp {now} regressed behind previous monotonic timestamp {previous}")]
    ClockRegression {
        /// Previously recorded timestamp (Unix seconds).
        previous: u64,
        /// Supplied current timestamp (Unix seconds).
        now: u64,
    },
    /// Requested lease TTL was zero.
    #[error("invalid lease TTL {ttl_secs}s; must be at least 1")]
    InvalidLeaseTtl {
        /// Rejected TTL in seconds.
        ttl_secs: u64,
    },
    /// Adding a lease TTL overflowed `u64`.
    #[error("timestamp overflow adding {delta}s to {base}")]
    TimestampOverflow {
        /// Base timestamp (Unix seconds).
        base: u64,
        /// Delta in seconds.
        delta: u64,
    },
    /// A reason string for escalation, failure, or cancellation was blank.
    #[error("reason must not be blank")]
    EmptyReason,
    /// `WaitingChild` requires at least one child work ID.
    #[error("waiting_child requires at least one child work id")]
    EmptyChildren,
    /// Structural invariant violation on a contract.
    #[error("invalid work contract: {reason}")]
    InvalidContract {
        /// Description of the violated invariant.
        reason: String,
    },
}

/// Why an operation on [`SupervisionTree`](crate::tree::SupervisionTree) failed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum TreeError {
    /// Configured `max_depth` must be at least `1`.
    #[error("max_depth must be at least 1")]
    InvalidMaxDepth,
    /// An agent with this identifier already exists in the tree.
    #[error("duplicate agent `{agent}` in supervision tree")]
    DuplicateAgent {
        /// Duplicate agent identifier.
        agent: AgentId,
    },
    /// The referenced agent is not registered in the tree.
    #[error("agent `{agent}` not found in supervision tree")]
    AgentNotFound {
        /// Missing agent identifier.
        agent: AgentId,
    },
    /// A node referenced a supervisor agent that does not exist in the tree.
    #[error("agent `{agent}` references unknown supervisor `{supervisor}`")]
    UnknownSupervisor {
        /// Child agent identifier.
        agent: AgentId,
        /// Missing supervisor agent identifier.
        supervisor: AgentId,
    },
    /// An agent may not report directly to itself.
    #[error("agent `{agent}` cannot report to itself")]
    SelfReport {
        /// Self-reporting agent identifier.
        agent: AgentId,
    },
    /// Adding or reparenting would introduce a cycle in `reports_to`.
    #[error("cycle detected involving `{agent}`: {chain:?}")]
    CycleDetected {
        /// Agent where the cycle was detected.
        agent: AgentId,
        /// Ordered agent chain witnessing the cycle.
        chain: Vec<AgentId>,
    },
    /// A node or one of its descendants would exceed the tree's `max_depth`.
    #[error("agent `{agent}` reaches depth {depth}, exceeding max_depth {max_depth}")]
    MaxDepthExceeded {
        /// Agent exceeding the depth limit.
        agent: AgentId,
        /// Resulting depth (human root is `0`, direct reports are `1`).
        depth: usize,
        /// Configured ceiling.
        max_depth: usize,
    },
    /// An agent cannot be removed while other agents still report to it.
    #[error("agent `{agent}` still has {count} direct report(s)")]
    HasDirectReports {
        /// Supervisor agent identifier.
        agent: AgentId,
        /// Count of direct reports.
        count: usize,
    },
}

/// Why a budget configuration, slice, or usage update failed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum BudgetError {
    /// Brake percentages failed `1 <= soft_warn_pct <= hard_brake_pct <= 100`.
    #[error("invalid brake thresholds: soft={soft_warn_pct}%, hard={hard_brake_pct}%")]
    InvalidThresholds {
        /// Requested soft-warn percentage.
        soft_warn_pct: u8,
        /// Requested hard-brake percentage.
        hard_brake_pct: u8,
    },
    /// Requested child budget exceeds the parent's remaining unreserved allowance.
    #[error("child {dimension} budget {requested} exceeds parent remaining {remaining}")]
    ExceedsParentRemaining {
        /// Overflowing budget dimension.
        dimension: BudgetDimension,
        /// Amount requested for the child slice.
        requested: u64,
        /// Unreserved remaining amount available on the parent.
        remaining: u64,
    },
    /// Adding usage or reservations would overflow `u64`.
    #[error("arithmetic overflow in {dimension} budget counter")]
    Overflow {
        /// Overflowing budget dimension.
        dimension: BudgetDimension,
    },
}

/// Top-level crate error unifying identifier, contract, tree, and budget errors.
#[derive(Clone, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum SuperviseError {
    /// Identifier validation failed.
    #[error(transparent)]
    Id(#[from] IdError),
    /// Work contract transition or fencing failed.
    #[error(transparent)]
    Contract(#[from] ContractError),
    /// Supervision tree validation or mutation failed.
    #[error(transparent)]
    Tree(#[from] TreeError),
    /// Budget slicing, threshold, or accounting failed.
    #[error(transparent)]
    Budget(#[from] BudgetError),
    /// Referenced work contract was not found.
    #[error("work contract `{work_id}` not found")]
    UnknownWork {
        /// Missing work identifier.
        work_id: WorkId,
    },
}
