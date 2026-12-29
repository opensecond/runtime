//! Secret-redacted bearer tokens and `NAME=TOKEN` line parsing.
//!
//! [`BearerToken`] wraps a validated token in [`Zeroizing<String>`] so its heap bytes are wiped
//! on drop, and its [`fmt::Debug`] implementation always prints `BearerToken(<redacted>)`.
//! [`parse_token_lines`] turns plain text `NAME=TOKEN` configurations (ignoring blank lines and
//! `#` comments) into a [`TokenMap`] without touching the filesystem.

use std::collections::BTreeMap;
use std::fmt;

use zeroize::Zeroizing;

use crate::error::TokenParseError;

/// Maximum permitted length of a single bearer token in bytes.
pub const MAX_TOKEN_BYTES: usize = 4096;

/// A validated bearer token whose [`Debug`](fmt::Debug) output is always redacted and whose
/// backing memory is zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct BearerToken(Zeroizing<String>);

impl BearerToken {
    /// Validates and wraps a bearer token.
    ///
    /// Accepts 1 to [`MAX_TOKEN_BYTES`] visible ASCII bytes (`0x21..=0x7E`, no spaces, tabs, or
    /// control characters) so the token cannot inject headers into an `Authorization` value.
    ///
    /// # Errors
    ///
    /// Returns [`TokenParseError::EmptyToken`] or [`TokenParseError::InvalidToken`].
    pub fn new(token: impl Into<String>) -> Result<Self, TokenParseError> {
        let token = Zeroizing::new(token.into());
        validate_token(&token, 1)?;
        Ok(Self(token))
    }

    /// Returns the raw token string. Callers should avoid logging or formatting this value.
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    /// Builds a zeroizing `Bearer <token>` header value suitable for HTTP `Authorization`.
    pub fn header_value(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("Bearer {}", self.0.as_str()))
    }
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BearerToken(<redacted>)")
    }
}

/// An in-memory lookup table mapping logical endpoint names to [`BearerToken`]s.
///
/// Entries are stored in sorted order by name. Its [`Debug`](fmt::Debug) output inherits
/// [`BearerToken`]'s redaction so printing a `TokenMap` never reveals secrets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenMap {
    entries: BTreeMap<String, BearerToken>,
}

impl TokenMap {
    /// Creates an empty token map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses `NAME=TOKEN` lines into a [`TokenMap`]. See [`parse_token_lines`] for rules.
    ///
    /// # Errors
    ///
    /// Returns the first [`TokenParseError`] encountered.
    pub fn parse(text: &str) -> Result<Self, TokenParseError> {
        parse_token_lines(text)
    }

    /// Looks up the bearer token associated with `name`.
    pub fn lookup(&self, name: &str) -> Option<&BearerToken> {
        self.entries.get(name)
    }

    /// Inserts or replaces the token for `name`, returning the previous token if any.
    pub fn insert(&mut self, name: impl Into<String>, token: BearerToken) -> Option<BearerToken> {
        self.entries.insert(name.into(), token)
    }

    /// Number of stored entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when the map holds no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterates over stored entry names in sorted order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }
}

/// Parses `NAME=TOKEN` configuration text into a [`TokenMap`].
///
/// Rules:
/// - Both `\n` and `\r\n` line endings are supported.
/// - Blank lines (whitespace only) and lines whose trimmed text starts with `#` are ignored.
/// - The first `=` separates `NAME` from `TOKEN`; subsequent `=` characters remain part of
///   `TOKEN` (for example, base64 padding).
/// - Leading and trailing whitespace around `NAME` and `TOKEN` is trimmed.
/// - `NAME` must be non-empty and contain only visible ASCII characters other than `=`.
/// - `TOKEN` must be non-empty, at most [`MAX_TOKEN_BYTES`] bytes, and contain only visible
///   ASCII characters (`0x21..=0x7E`).
/// - If a `NAME` appears more than once, the later entry overwrites the earlier one.
///
/// # Errors
///
/// Returns [`TokenParseError`] with the 1-indexed line number of the first invalid line.
pub fn parse_token_lines(text: &str) -> Result<TokenMap, TokenParseError> {
    let mut map = TokenMap::new();
    for (index, raw_line) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (raw_name, raw_token) = line
            .split_once('=')
            .ok_or(TokenParseError::MissingSeparator { line: line_no })?;
        let name = raw_name.trim();
        let token = raw_token.trim();
        validate_name(name, line_no)?;
        validate_token(token, line_no)?;
        map.insert(
            name.to_owned(),
            BearerToken(Zeroizing::new(token.to_owned())),
        );
    }
    Ok(map)
}

fn validate_name(name: &str, line: usize) -> Result<(), TokenParseError> {
    if name.is_empty() {
        return Err(TokenParseError::EmptyName { line });
    }
    if !name.bytes().all(|b| b.is_ascii_graphic() && b != b'=') {
        return Err(TokenParseError::InvalidName {
            line,
            reason: "must contain only visible ASCII characters other than '='",
        });
    }
    Ok(())
}

fn validate_token(token: &str, line: usize) -> Result<(), TokenParseError> {
    if token.is_empty() {
        return Err(TokenParseError::EmptyToken { line });
    }
    if token.len() > MAX_TOKEN_BYTES {
        return Err(TokenParseError::InvalidToken {
            line,
            reason: "exceeds maximum length of 4096 bytes",
        });
    }
    if !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(TokenParseError::InvalidToken {
            line,
            reason: "must contain only visible ASCII characters (no whitespace or control bytes)",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_comments_blanks_whitespace_and_equals_in_token() {
        let input = "\
            # comment line\r\n\
            \n\
            alpha = tok_123 \r\n\
            beta=abc=def==\n\
              # indented comment\n\
            gamma=first\n\
            gamma=second\n";
        let map = parse_token_lines(input).unwrap();
        assert_eq!(map.len(), 3);
        assert_eq!(
            map.lookup("alpha").map(BearerToken::expose),
            Some("tok_123")
        );
        assert_eq!(
            map.lookup("beta").map(BearerToken::expose),
            Some("abc=def==")
        );
        assert_eq!(map.lookup("gamma").map(BearerToken::expose), Some("second"));
        assert!(map.lookup("missing").is_none());
    }

    #[test]
    fn rejects_malformed_lines_with_line_numbers() {
        assert_eq!(
            parse_token_lines("ok=1\nno_equals\n").unwrap_err(),
            TokenParseError::MissingSeparator { line: 2 }
        );
        assert_eq!(
            parse_token_lines("=secret\n").unwrap_err(),
            TokenParseError::EmptyName { line: 1 }
        );
        assert_eq!(
            parse_token_lines("bad name=secret\n").unwrap_err(),
            TokenParseError::InvalidName {
                line: 1,
                reason: "must contain only visible ASCII characters other than '='",
            }
        );
        assert_eq!(
            parse_token_lines("empty=\n").unwrap_err(),
            TokenParseError::EmptyToken { line: 1 }
        );
        assert_eq!(
            parse_token_lines("ws=has space\n").unwrap_err(),
            TokenParseError::InvalidToken {
                line: 1,
                reason: "must contain only visible ASCII characters (no whitespace or control bytes)",
            }
        );
    }

    #[test]
    fn debug_redacts_token_and_map() {
        let secret = "super-secret-value-987654";
        let token = BearerToken::new(secret).unwrap();
        assert!(!format!("{token:?}").contains(secret));
        let mut map = TokenMap::new();
        map.insert("node-a", token);
        let debug = format!("{map:?}");
        assert!(debug.contains("node-a"));
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains(secret));
    }
}
