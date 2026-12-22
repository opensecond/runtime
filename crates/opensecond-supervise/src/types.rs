//! Validated identifiers, [`Principal`], monotonic [`FenceToken`], [`RoleTier`], and
//! [`VisibilityOverride`].

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{ContractError, IdError};

/// Maximum byte length for validated ASCII identifiers ([`WorkId`], [`AgentId`], [`HumanId`]).
pub const ID_MAX_LEN: usize = 128;

fn validate_id(text: &str) -> Result<(), IdError> {
    if text.is_empty() {
        return Err(IdError::Empty);
    }
    if text.len() > ID_MAX_LEN {
        return Err(IdError::TooLong {
            max: ID_MAX_LEN,
            found: text.len(),
        });
    }
    if text.contains("..") {
        return Err(IdError::TraversalForbidden);
    }
    for (idx, ch) in text.char_indices() {
        if ch.is_control() {
            return Err(IdError::ControlCharacter {
                codepoint: u32::from(ch),
                position: idx,
            });
        }
        if idx == 0 {
            if !ch.is_ascii_alphanumeric() {
                return Err(IdError::LeadingCharacter { ch });
            }
        } else if !(ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '/' | '-')) {
            return Err(IdError::InvalidCharacter { ch, position: idx });
        }
    }
    Ok(())
}

macro_rules! define_id {
    ($(#[$meta:meta])* $name:ident, $label:literal) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Validates and constructs a new identifier.
            ///
            /// # Errors
            ///
            /// Returns [`IdError`] if empty, longer than [`ID_MAX_LEN`], containing `..`, or using
            /// control or disallowed ASCII characters.
            pub fn new(raw: impl AsRef<str>) -> Result<Self, IdError> {
                Self::parse(raw.as_ref())
            }

            /// Parses a string slice into a validated identifier.
            ///
            /// # Errors
            ///
            /// Returns [`IdError`] if validation fails.
            pub fn parse(text: &str) -> Result<Self, IdError> {
                validate_id(text)?;
                Ok(Self(text.to_owned()))
            }

            /// Returns the identifier as a string slice.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = IdError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({:?})", $label, self.0)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = <Cow<'de, str>>::deserialize(deserializer)?;
                Self::parse(&text).map_err(serde::de::Error::custom)
            }
        }
    };
}

define_id!(
    /// Validated identifier for a supervised unit of work.
    WorkId,
    "WorkId"
);
define_id!(
    /// Validated identifier for an agent in the supervision tree.
    AgentId,
    "AgentId"
);
define_id!(
    /// Validated identifier for a human root owner in the supervision tree.
    HumanId,
    "HumanId"
);

/// Accountable owner, supervisor, or escalation target.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Principal {
    /// Human owner at the root of a supervision branch.
    Human(HumanId),
    /// Persistent or delegated agent registered in a supervision tree.
    Agent(AgentId),
}

impl Principal {
    /// Validates and constructs a [`Principal::Human`].
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if `raw` is not a valid [`HumanId`].
    pub fn human(raw: impl AsRef<str>) -> Result<Self, IdError> {
        Ok(Self::Human(HumanId::new(raw)?))
    }

    /// Validates and constructs a [`Principal::Agent`].
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if `raw` is not a valid [`AgentId`].
    pub fn agent(raw: impl AsRef<str>) -> Result<Self, IdError> {
        Ok(Self::Agent(AgentId::new(raw)?))
    }

    /// Returns `true` if this principal is a human.
    pub const fn is_human(&self) -> bool {
        matches!(self, Self::Human(_))
    }

    /// Returns `true` if this principal is an agent.
    pub const fn is_agent(&self) -> bool {
        matches!(self, Self::Agent(_))
    }

    /// Returns the inner [`HumanId`] when this principal is a human.
    pub const fn as_human(&self) -> Option<&HumanId> {
        match self {
            Self::Human(id) => Some(id),
            Self::Agent(_) => None,
        }
    }

    /// Returns the inner [`AgentId`] when this principal is an agent.
    pub const fn as_agent(&self) -> Option<&AgentId> {
        match self {
            Self::Agent(id) => Some(id),
            Self::Human(_) => None,
        }
    }
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Human(id) => write!(f, "human:{id}"),
            Self::Agent(id) => write!(f, "agent:{id}"),
        }
    }
}

/// Strictly monotonic 64-bit fencing token incremented on every lease acquisition.
///
/// [`FenceToken::ZERO`] marks a contract that has never been leased; active leases always hold a
/// token `>= 1` ([`FenceToken::FIRST`]).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct FenceToken(u64);

impl FenceToken {
    /// Pre-lease fencing token (`0`).
    pub const ZERO: Self = Self(0);

    /// First valid active-lease fencing token (`1`).
    pub const FIRST: Self = Self(1);

    /// Wraps a raw `u64` into a [`FenceToken`].
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// Returns the underlying monotonic `u64`.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Returns `true` if this token is [`FenceToken::ZERO`].
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Advances the fencing token strictly by `+1`.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::FenceOverflow`] if already `u64::MAX`.
    pub const fn next(self) -> Result<Self, ContractError> {
        match self.0.checked_add(1) {
            Some(next) => Ok(Self(next)),
            None => Err(ContractError::FenceOverflow { current: self }),
        }
    }
}

impl fmt::Display for FenceToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Organizational tier of an agent within the supervision hierarchy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleTier {
    /// Executive coordinator reporting directly to the human owner.
    Chief,
    /// Domain lead managing specialists and internal delegation trees.
    Lead,
    /// Focused worker executing scoped or delegated tasks.
    Specialist,
}

/// Optional per-agent UI surface override applied before human-escalation bubbling.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum VisibilityOverride {
    /// Derive placement automatically from `reports_to` (direct reports on home, others tucked).
    #[default]
    Auto,
    /// Pin the agent to the direct home list even if it reports to another agent.
    Pinned,
    /// Tuck the agent into its branch lead's drawer unless a human escalation fires.
    Hidden,
}
