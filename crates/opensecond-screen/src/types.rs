//! Validated identifiers, [`Principal`], [`AccessMode`], and constant-time [`TokenMac`].

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::IdError;

/// Maximum byte length for validated ASCII identifiers.
pub const ID_MAX_LEN: usize = 128;

/// Byte length of an `HMAC-SHA256` authentication tag.
pub const TOKEN_MAC_LEN: usize = 32;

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
    /// Validated identifier for a managed Cloud Computer VM.
    VmId,
    "VmId"
);
define_id!(
    /// Validated identifier for a live-screen session.
    SessionId,
    "SessionId"
);
define_id!(
    /// Validated identifier for an attached viewer connection.
    ViewerId,
    "ViewerId"
);
define_id!(
    /// Validated identifier for a human owner principal.
    HumanId,
    "HumanId"
);
define_id!(
    /// Validated identifier for an automated agent principal.
    AgentId,
    "AgentId"
);
define_id!(
    /// Validated unique identifier (`jti`) for a single-use viewer token.
    TokenId,
    "TokenId"
);

/// Authenticated actor holding a viewer grant or controlling a live screen.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Principal {
    /// Human account principal.
    Human(HumanId),
    /// Automated agent principal.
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

    /// Returns `true` when this principal is a human account.
    pub const fn is_human(&self) -> bool {
        matches!(self, Self::Human(_))
    }

    /// Returns `true` when this principal is an automated agent.
    pub const fn is_agent(&self) -> bool {
        matches!(self, Self::Agent(_))
    }

    /// Returns the underlying identifier string without its kind prefix.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Human(id) => id.as_str(),
            Self::Agent(id) => id.as_str(),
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

/// Authority level granted to a live-screen viewer token or session attachment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    /// Read-only frame viewing without input injection or viewport mutation.
    ViewOnly,
    /// Frame viewing plus eligibility to hold single-controller input arbitration.
    Interactive,
}

impl AccessMode {
    /// Returns `true` if this mode permits input injection and viewport mutation.
    pub const fn allows_input(self) -> bool {
        matches!(self, Self::Interactive)
    }

    /// Returns `true` if `self` grants at least the authority required by `required`.
    pub const fn satisfies(self, required: Self) -> bool {
        matches!(
            (self, required),
            (Self::Interactive, _) | (Self::ViewOnly, Self::ViewOnly)
        )
    }

    /// Returns the stable snake-case name of this access mode.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ViewOnly => "view_only",
            Self::Interactive => "interactive",
        }
    }
}

impl fmt::Display for AccessMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 32-byte authentication tag compared in constant time and redacted from `Debug` output.
#[derive(Clone)]
pub struct TokenMac([u8; TOKEN_MAC_LEN]);

impl TokenMac {
    /// Wraps a raw 32-byte tag.
    pub const fn from_bytes(bytes: [u8; TOKEN_MAC_LEN]) -> Self {
        Self(bytes)
    }

    /// Parses a strict 64-character lowercase hexadecimal tag string.
    ///
    /// # Errors
    ///
    /// Returns [`IdError::InvalidMacHex`] if the string length is not 64 bytes or contains any
    /// non-lowercase-hexadecimal character.
    pub fn from_hex(hex: &str) -> Result<Self, IdError> {
        let raw = hex.as_bytes();
        if raw.len() != TOKEN_MAC_LEN * 2 {
            return Err(IdError::InvalidMacHex {
                reason: "expected exactly 64 lowercase hex characters",
            });
        }
        let mut out = [0u8; TOKEN_MAC_LEN];
        let (pairs, _) = raw.as_chunks::<2>();
        for (slot, pair) in out.iter_mut().zip(pairs) {
            let hi = decode_lower_hex_nibble(pair[0])?;
            let lo = decode_lower_hex_nibble(pair[1])?;
            *slot = (hi << 4) | lo;
        }
        Ok(Self(out))
    }

    /// Returns the raw 32-byte authentication tag.
    pub const fn as_bytes(&self) -> &[u8; TOKEN_MAC_LEN] {
        &self.0
    }

    /// Encodes the tag as 64 lowercase hexadecimal characters.
    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut buf = [0u8; TOKEN_MAC_LEN * 2];
        for (idx, &byte) in self.0.iter().enumerate() {
            buf[idx * 2] = HEX[usize::from(byte >> 4)];
            buf[idx * 2 + 1] = HEX[usize::from(byte & 0x0f)];
        }
        String::from_utf8(buf.to_vec()).unwrap_or_default()
    }
}

const fn decode_lower_hex_nibble(byte: u8) -> Result<u8, IdError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(IdError::InvalidMacHex {
            reason: "contains non-lowercase-hex character",
        }),
    }
}

impl Zeroize for TokenMac {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for TokenMac {}

impl Drop for TokenMac {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl PartialEq for TokenMac {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Eq for TokenMac {}

impl fmt::Debug for TokenMac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenMac([REDACTED])")
    }
}

impl FromStr for TokenMac {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl Serialize for TokenMac {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for TokenMac {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <Cow<'de, str>>::deserialize(deserializer)?;
        Self::from_hex(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ids_and_rejects_bad_inputs() {
        assert_eq!(
            VmId::new("vm-alpha:01/eu_1.a").unwrap().as_str(),
            "vm-alpha:01/eu_1.a"
        );
        assert!(matches!(VmId::new(""), Err(IdError::Empty)));
        assert!(matches!(
            SessionId::new("a".repeat(ID_MAX_LEN + 1)),
            Err(IdError::TooLong { .. })
        ));
        assert!(matches!(
            ViewerId::new("viewer/../admin"),
            Err(IdError::TraversalForbidden)
        ));
        assert!(matches!(
            TokenId::new("tok\n1"),
            Err(IdError::ControlCharacter { .. })
        ));
        assert!(matches!(
            HumanId::new("-owner"),
            Err(IdError::LeadingCharacter { ch: '-' })
        ));
        assert!(matches!(
            AgentId::new("agent@host"),
            Err(IdError::InvalidCharacter {
                ch: '@',
                position: 5
            })
        ));
    }

    #[test]
    fn serde_rejects_invalid_id() {
        let parsed: Result<ViewerId, _> = serde_json::from_str("\"../escape\"");
        assert!(parsed.is_err());
        let valid = ViewerId::new("viewer-1").unwrap();
        let json = serde_json::to_string(&valid).unwrap();
        assert_eq!(serde_json::from_str::<ViewerId>(&json).unwrap(), valid);
    }

    #[test]
    fn principal_and_access_mode_helpers() {
        let human = Principal::human("owner-1").unwrap();
        let agent = Principal::agent("runner-1").unwrap();
        assert!(human.is_human() && !human.is_agent());
        assert!(agent.is_agent() && !agent.is_human());
        assert_eq!(human.to_string(), "human:owner-1");
        assert_eq!(agent.to_string(), "agent:runner-1");

        assert!(!AccessMode::ViewOnly.allows_input());
        assert!(AccessMode::Interactive.allows_input());
        assert!(AccessMode::ViewOnly.satisfies(AccessMode::ViewOnly));
        assert!(!AccessMode::ViewOnly.satisfies(AccessMode::Interactive));
        assert!(AccessMode::Interactive.satisfies(AccessMode::ViewOnly));
        assert!(AccessMode::Interactive.satisfies(AccessMode::Interactive));
    }

    #[test]
    fn token_mac_hex_ct_eq_and_redacted_debug() {
        let mac = TokenMac::from_bytes([0xab; TOKEN_MAC_LEN]);
        let hex = mac.to_hex();
        assert_eq!(hex.len(), 64);
        assert_eq!(TokenMac::from_hex(&hex).unwrap(), mac);
        assert_ne!(TokenMac::from_bytes([0xac; TOKEN_MAC_LEN]), mac);
        assert_eq!(format!("{mac:?}"), "TokenMac([REDACTED])");
        assert!(TokenMac::from_hex(&hex.to_ascii_uppercase()).is_err());
        assert!(TokenMac::from_hex("abcd").is_err());

        let json = serde_json::to_string(&mac).unwrap();
        assert_eq!(serde_json::from_str::<TokenMac>(&json).unwrap(), mac);
    }
}
