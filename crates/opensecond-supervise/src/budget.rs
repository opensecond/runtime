//! Parent-to-child budget slicing and deterministic soft/hard brake evaluation.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::BudgetError;

/// Default percentage triggering a soft warning (`80%`).
pub const DEFAULT_SOFT_WARN_PCT: u8 = 80;

/// Default percentage triggering a hard execution brake (`100%`).
pub const DEFAULT_HARD_BRAKE_PCT: u8 = 100;

/// Tracked resource dimension in a [`WorkBudget`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetDimension {
    /// Model tokens consumed.
    Tokens,
    /// Estimated monetary cost in integer cents.
    CostCents,
    /// Number of agent turns executed.
    Turns,
    /// Wall-clock execution seconds accrued.
    DurationSecs,
}

impl fmt::Display for BudgetDimension {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Tokens => "tokens",
            Self::CostCents => "cost_cents",
            Self::Turns => "turns",
            Self::DurationSecs => "duration_secs",
        };
        f.write_str(name)
    }
}

/// Upper bounds for all four supervised budget dimensions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BudgetLimits {
    /// Maximum allowed tokens.
    pub max_tokens: u64,
    /// Maximum allowed cost in cents.
    pub max_cost_cents: u64,
    /// Maximum allowed turns.
    pub max_turns: u64,
    /// Maximum allowed duration in seconds.
    pub max_duration_secs: u64,
}

impl BudgetLimits {
    /// All-zero budget limits.
    pub const ZERO: Self = Self {
        max_tokens: 0,
        max_cost_cents: 0,
        max_turns: 0,
        max_duration_secs: 0,
    };

    /// Returns the limit for a specific [`BudgetDimension`].
    pub const fn get(self, dimension: BudgetDimension) -> u64 {
        match dimension {
            BudgetDimension::Tokens => self.max_tokens,
            BudgetDimension::CostCents => self.max_cost_cents,
            BudgetDimension::Turns => self.max_turns,
            BudgetDimension::DurationSecs => self.max_duration_secs,
        }
    }

    fn checked_add(self, rhs: Self) -> Result<Self, BudgetError> {
        Ok(Self {
            max_tokens: self.max_tokens.checked_add(rhs.max_tokens).ok_or(
                BudgetError::Overflow {
                    dimension: BudgetDimension::Tokens,
                },
            )?,
            max_cost_cents: self.max_cost_cents.checked_add(rhs.max_cost_cents).ok_or(
                BudgetError::Overflow {
                    dimension: BudgetDimension::CostCents,
                },
            )?,
            max_turns: self
                .max_turns
                .checked_add(rhs.max_turns)
                .ok_or(BudgetError::Overflow {
                    dimension: BudgetDimension::Turns,
                })?,
            max_duration_secs: self
                .max_duration_secs
                .checked_add(rhs.max_duration_secs)
                .ok_or(BudgetError::Overflow {
                    dimension: BudgetDimension::DurationSecs,
                })?,
        })
    }

    const fn saturating_sub(self, rhs: Self) -> Self {
        Self {
            max_tokens: self.max_tokens.saturating_sub(rhs.max_tokens),
            max_cost_cents: self.max_cost_cents.saturating_sub(rhs.max_cost_cents),
            max_turns: self.max_turns.saturating_sub(rhs.max_turns),
            max_duration_secs: self.max_duration_secs.saturating_sub(rhs.max_duration_secs),
        }
    }
}

/// Cumulative resource usage across all four dimensions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BudgetUsage {
    /// Tokens consumed.
    pub tokens: u64,
    /// Cost consumed in cents.
    pub cost_cents: u64,
    /// Turns executed.
    pub turns: u64,
    /// Seconds elapsed.
    pub duration_secs: u64,
}

impl BudgetUsage {
    /// All-zero usage record.
    pub const ZERO: Self = Self {
        tokens: 0,
        cost_cents: 0,
        turns: 0,
        duration_secs: 0,
    };

    /// Returns usage for a specific [`BudgetDimension`].
    pub const fn get(self, dimension: BudgetDimension) -> u64 {
        match dimension {
            BudgetDimension::Tokens => self.tokens,
            BudgetDimension::CostCents => self.cost_cents,
            BudgetDimension::Turns => self.turns,
            BudgetDimension::DurationSecs => self.duration_secs,
        }
    }

    /// Checked componentwise addition.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::Overflow`] if any counter would exceed `u64::MAX`.
    pub fn checked_add(self, rhs: Self) -> Result<Self, BudgetError> {
        Ok(Self {
            tokens: self
                .tokens
                .checked_add(rhs.tokens)
                .ok_or(BudgetError::Overflow {
                    dimension: BudgetDimension::Tokens,
                })?,
            cost_cents: self.cost_cents.checked_add(rhs.cost_cents).ok_or(
                BudgetError::Overflow {
                    dimension: BudgetDimension::CostCents,
                },
            )?,
            turns: self
                .turns
                .checked_add(rhs.turns)
                .ok_or(BudgetError::Overflow {
                    dimension: BudgetDimension::Turns,
                })?,
            duration_secs: self.duration_secs.checked_add(rhs.duration_secs).ok_or(
                BudgetError::Overflow {
                    dimension: BudgetDimension::DurationSecs,
                },
            )?,
        })
    }

    const fn saturating_add(self, rhs: Self) -> Self {
        Self {
            tokens: self.tokens.saturating_add(rhs.tokens),
            cost_cents: self.cost_cents.saturating_add(rhs.cost_cents),
            turns: self.turns.saturating_add(rhs.turns),
            duration_secs: self.duration_secs.saturating_add(rhs.duration_secs),
        }
    }
}

/// Percentage thresholds for soft warning and hard brake decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BrakeThresholds {
    /// Percentage (`1..=hard_brake_pct`) triggering [`BrakeDecision::SoftWarn`].
    pub soft_warn_pct: u8,
    /// Percentage (`soft_warn_pct..=100`) triggering [`BrakeDecision::HardBrake`].
    pub hard_brake_pct: u8,
}

impl Default for BrakeThresholds {
    fn default() -> Self {
        Self {
            soft_warn_pct: DEFAULT_SOFT_WARN_PCT,
            hard_brake_pct: DEFAULT_HARD_BRAKE_PCT,
        }
    }
}

impl BrakeThresholds {
    /// Validates and constructs custom percentage thresholds.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::InvalidThresholds`] unless
    /// `1 <= soft_warn_pct <= hard_brake_pct <= 100`.
    pub const fn new(soft_warn_pct: u8, hard_brake_pct: u8) -> Result<Self, BudgetError> {
        if soft_warn_pct == 0 || soft_warn_pct > hard_brake_pct || hard_brake_pct > 100 {
            return Err(BudgetError::InvalidThresholds {
                soft_warn_pct,
                hard_brake_pct,
            });
        }
        Ok(Self {
            soft_warn_pct,
            hard_brake_pct,
        })
    }

    const fn validate(self) -> Result<(), BudgetError> {
        match Self::new(self.soft_warn_pct, self.hard_brake_pct) {
            Ok(_) => Ok(()),
            Err(err) => Err(err),
        }
    }
}

/// Single dimension that crossed a warning or hard-brake threshold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DimensionBreach {
    /// Dimension that triggered the breach.
    pub dimension: BudgetDimension,
    /// Spent units observed.
    pub used: u64,
    /// Configured ceiling for this dimension.
    pub limit: u64,
}

/// Deterministic brake outcome comparing total spend against limits and thresholds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BrakeDecision {
    /// Spend remains strictly below the soft-warn threshold in every dimension.
    Ok,
    /// At least one dimension reached the soft-warn threshold without hitting hard brake.
    SoftWarn {
        /// Soft-warn threshold percentage applied.
        threshold_pct: u8,
        /// All dimensions at or above `threshold_pct`.
        breaches: Vec<DimensionBreach>,
    },
    /// At least one dimension reached the hard-brake threshold.
    HardBrake {
        /// Hard-brake threshold percentage applied.
        threshold_pct: u8,
        /// All dimensions at or above `threshold_pct`.
        breaches: Vec<DimensionBreach>,
    },
}

impl BrakeDecision {
    /// Returns `true` when spend is within normal operating limits.
    pub const fn is_ok(&self) -> bool {
        matches!(self, Self::Ok)
    }

    /// Returns `true` when a soft warning fired.
    pub const fn is_soft_warn(&self) -> bool {
        matches!(self, Self::SoftWarn { .. })
    }

    /// Returns `true` when a hard brake fired.
    pub const fn is_hard_brake(&self) -> bool {
        matches!(self, Self::HardBrake { .. })
    }
}

const ALL_DIMENSIONS: [BudgetDimension; 4] = [
    BudgetDimension::Tokens,
    BudgetDimension::CostCents,
    BudgetDimension::Turns,
    BudgetDimension::DurationSecs,
];

/// Budget envelope enforcing non-oversubscribed parent-to-child slicing and exact brakes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkBudget {
    /// Maximum allowance granted to this contract (including child slices).
    pub limits: BudgetLimits,
    /// Usage recorded directly by this contract.
    pub own_spent: BudgetUsage,
    /// Settled usage returned from completed or canceled children.
    pub settled_children_spent: BudgetUsage,
    /// Allowance currently reserved by active (unsettled) child slices.
    pub reserved_for_children: BudgetLimits,
}

impl WorkBudget {
    /// Creates a fresh [`WorkBudget`] with zero spend and zero active reservations.
    pub const fn new(limits: BudgetLimits) -> Self {
        Self {
            limits,
            own_spent: BudgetUsage::ZERO,
            settled_children_spent: BudgetUsage::ZERO,
            reserved_for_children: BudgetLimits::ZERO,
        }
    }

    /// Returns combined own and settled-child spend (saturating).
    pub const fn total_spent(&self) -> BudgetUsage {
        self.own_spent.saturating_add(self.settled_children_spent)
    }

    /// Returns unspent, unreserved allowance available for own work or new child slices.
    pub const fn remaining(&self) -> BudgetLimits {
        let spent = self.total_spent();
        let committed = BudgetLimits {
            max_tokens: spent
                .tokens
                .saturating_add(self.reserved_for_children.max_tokens),
            max_cost_cents: spent
                .cost_cents
                .saturating_add(self.reserved_for_children.max_cost_cents),
            max_turns: spent
                .turns
                .saturating_add(self.reserved_for_children.max_turns),
            max_duration_secs: spent
                .duration_secs
                .saturating_add(self.reserved_for_children.max_duration_secs),
        };
        self.limits.saturating_sub(committed)
    }

    /// Reserves a child slice out of `self.remaining()`, leaving `self` unchanged on failure.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::ExceedsParentRemaining`] if any dimension exceeds unreserved
    /// remaining allowance, or [`BudgetError::Overflow`] on counter overflow.
    pub fn slice_for_child(&mut self, requested: BudgetLimits) -> Result<Self, BudgetError> {
        let rem = self.remaining();
        for dim in ALL_DIMENSIONS {
            let req = requested.get(dim);
            let avail = rem.get(dim);
            if req > avail {
                return Err(BudgetError::ExceedsParentRemaining {
                    dimension: dim,
                    requested: req,
                    remaining: avail,
                });
            }
        }
        self.reserved_for_children = self.reserved_for_children.checked_add(requested)?;
        Ok(Self::new(requested))
    }

    /// Settles a child budget back into this parent, releasing unused reservation.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::Overflow`] if adding the child's spend would overflow `u64`.
    pub fn settle_child(&mut self, child: &Self) -> Result<(), BudgetError> {
        let new_settled = self
            .settled_children_spent
            .checked_add(child.total_spent())?;
        self.reserved_for_children = self.reserved_for_children.saturating_sub(child.limits);
        self.settled_children_spent = new_settled;
        Ok(())
    }

    /// Records direct usage on this budget and immediately evaluates brake thresholds.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::InvalidThresholds`] or [`BudgetError::Overflow`].
    pub fn record_usage(
        &mut self,
        delta: BudgetUsage,
        thresholds: &BrakeThresholds,
    ) -> Result<BrakeDecision, BudgetError> {
        thresholds.validate()?;
        self.own_spent = self.own_spent.checked_add(delta)?;
        self.evaluate(thresholds)
    }

    /// Evaluates [`Self::total_spent`] against [`Self::limits`] using exact `u128` arithmetic.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::InvalidThresholds`] if `thresholds` is invalid.
    pub fn evaluate(&self, thresholds: &BrakeThresholds) -> Result<BrakeDecision, BudgetError> {
        thresholds.validate()?;
        let spent = self.total_spent();
        let mut hard = Vec::new();
        let mut soft = Vec::new();

        for dim in ALL_DIMENSIONS {
            let used = spent.get(dim);
            let limit = self.limits.get(dim);
            if limit == 0 {
                if used > 0 {
                    hard.push(DimensionBreach {
                        dimension: dim,
                        used,
                        limit,
                    });
                }
                continue;
            }
            let lhs = u128::from(used) * 100;
            let hard_rhs = u128::from(limit) * u128::from(thresholds.hard_brake_pct);
            let soft_rhs = u128::from(limit) * u128::from(thresholds.soft_warn_pct);
            if lhs >= hard_rhs {
                hard.push(DimensionBreach {
                    dimension: dim,
                    used,
                    limit,
                });
            } else if lhs >= soft_rhs {
                soft.push(DimensionBreach {
                    dimension: dim,
                    used,
                    limit,
                });
            }
        }

        if !hard.is_empty() {
            Ok(BrakeDecision::HardBrake {
                threshold_pct: thresholds.hard_brake_pct,
                breaches: hard,
            })
        } else if !soft.is_empty() {
            Ok(BrakeDecision::SoftWarn {
                threshold_pct: thresholds.soft_warn_pct,
                breaches: soft,
            })
        } else {
            Ok(BrakeDecision::Ok)
        }
    }
}
