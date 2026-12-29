//! Typed, `#[non_exhaustive]` errors separating transport failures, protocol/framing failures,
//! HTTP status failures, token parsing errors, and tool-level refusals (`isError: true`).

use std::fmt;
use std::string::FromUtf8Error;

use serde_json::Value;

use crate::jsonrpc::RequestId;

/// Maximum bytes of a non-2xx HTTP response body retained in [`McpError::HttpStatus`].
const MAX_HTTP_ERROR_BODY_BYTES: usize = 512;

/// Top-level error returned by `opensecond-mcp-client` operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum McpError {
    /// The pluggable [`McpHttpTransport`](crate::http::McpHttpTransport) failed before yielding
    /// an HTTP response.
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),

    /// The server returned a non-2xx HTTP status code (after any single session re-initialize).
    #[error("unexpected HTTP status {status}: {body}")]
    HttpStatus {
        /// HTTP status code.
        status: u16,
        /// Bounded UTF-8 snippet of the response body.
        body: String,
    },

    /// The HTTP response, SSE stream, JSON-RPC envelope, or tool payload violated the protocol.
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),

    /// The MCP server executed the tool and returned `isError: true`.
    #[error("tool refused: {0}")]
    ToolRefused(#[from] ToolRefusedError),

    /// A `NAME=TOKEN` line failed validation.
    #[error("token parse error: {0}")]
    TokenParse(#[from] TokenParseError),
}

impl McpError {
    /// Builds an [`McpError::HttpStatus`] error, keeping at most a bounded UTF-8 prefix of the
    /// response body so callers can log the error safely without unbounded allocations.
    pub fn http_status(status: u16, body: &[u8]) -> Self {
        let raw = String::from_utf8_lossy(body);
        let snippet = truncate_utf8(&raw, MAX_HTTP_ERROR_BODY_BYTES);
        Self::HttpStatus {
            status,
            body: snippet.to_owned(),
        }
    }
}

/// Failure inside a caller-supplied [`McpHttpTransport`](crate::http::McpHttpTransport)
/// (DNS, TLS, timeout, connection reset, or missing mock script entry).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
#[non_exhaustive]
pub struct TransportError {
    message: String,
}

impl TransportError {
    /// Creates a new transport error with a human-readable description.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// The human-readable error message.
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Framing, session, JSON-RPC 2.0, or tool-schema mismatch error.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProtocolError {
    /// An `initialize` response succeeded without a non-empty `Mcp-Session-Id` header.
    #[error("initialize response did not include a non-empty Mcp-Session-Id header")]
    MissingSessionId,

    /// An HTTP response body was not valid UTF-8.
    #[error("response body is not valid UTF-8: {0}")]
    InvalidUtf8(#[from] FromUtf8Error),

    /// An HTTP body exceeded the configured size limit.
    #[error("response body of {actual} bytes exceeds limit of {limit} bytes")]
    BodyTooLarge {
        /// Actual byte length.
        actual: usize,
        /// Configured byte ceiling.
        limit: usize,
    },

    /// A `text/event-stream` payload could not be parsed cleanly.
    #[error("invalid SSE stream: {reason}")]
    InvalidSse {
        /// Why parsing failed.
        reason: &'static str,
    },

    /// A JSON-RPC 2.0 frame was malformed or carried an unsupported `Content-Type`.
    #[error("invalid JSON-RPC response: {reason}")]
    InvalidJsonRpc {
        /// Why decoding failed.
        reason: String,
    },

    /// No response matching the expected JSON-RPC request ID was found.
    #[error("no JSON-RPC response found for request id {expected}")]
    MissingResponseId {
        /// The request ID the client awaited.
        expected: RequestId,
    },

    /// The server returned a JSON-RPC `error` object rather than a `result`.
    #[error("JSON-RPC error{}: {message}", fmt_rpc_code(*code))]
    RpcError {
        /// Optional JSON-RPC numeric error code.
        code: Option<i64>,
        /// Server-supplied error message.
        message: String,
        /// Optional structured JSON error data.
        data: Option<Value>,
    },

    /// A JSON-RPC response had neither `result` nor `error`.
    #[error("JSON-RPC response contained neither result nor error")]
    MissingResult,

    /// A tool's `result` envelope or inner JSON payload did not match the expected schema.
    #[error("invalid tool result: {reason}")]
    InvalidToolResult {
        /// Why decoding failed.
        reason: String,
    },
}

/// An application-level refusal returned by a tool (`isError: true`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub struct ToolRefusedError {
    /// Optional structured error code extracted from JSON refusal text or `structuredContent`.
    pub code: Option<String>,
    /// Human-readable refusal message.
    pub message: String,
    /// Original raw text block (if any) when `message` was parsed from structured JSON.
    pub raw_text: Option<String>,
}

impl ToolRefusedError {
    /// Constructs a refusal error.
    pub fn new(code: Option<String>, message: impl Into<String>, raw_text: Option<String>) -> Self {
        Self {
            code: code.filter(|c| !c.is_empty()),
            message: message.into(),
            raw_text,
        }
    }
}

impl fmt::Display for ToolRefusedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.code {
            Some(code) => write!(f, "{code}: {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

/// Validation failure while parsing a `NAME=TOKEN` entry or constructing a
/// [`BearerToken`](crate::tokens::BearerToken).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TokenParseError {
    /// A non-blank, non-comment line lacked an `=` separator.
    #[error("line {line}: missing '=' separator")]
    MissingSeparator {
        /// 1-indexed line number.
        line: usize,
    },

    /// The entry name before `=` was empty after trimming.
    #[error("line {line}: empty token name")]
    EmptyName {
        /// 1-indexed line number.
        line: usize,
    },

    /// The entry name contained disallowed characters.
    #[error("line {line}: invalid token name: {reason}")]
    InvalidName {
        /// 1-indexed line number.
        line: usize,
        /// Why the name was rejected.
        reason: &'static str,
    },

    /// The token value was empty after trimming.
    #[error("line {line}: empty token value")]
    EmptyToken {
        /// 1-indexed line number.
        line: usize,
    },

    /// The token value contained whitespace, control bytes, or non-ASCII characters, or exceeded
    /// the maximum allowed length.
    #[error("line {line}: invalid token value: {reason}")]
    InvalidToken {
        /// 1-indexed line number.
        line: usize,
        /// Why the token was rejected.
        reason: &'static str,
    },
}

fn fmt_rpc_code(code: Option<i64>) -> String {
    match code {
        Some(code) => format!(" {code}"),
        None => String::new(),
    }
}

fn truncate_utf8(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}
