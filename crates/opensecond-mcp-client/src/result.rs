//! MCP `tools/call` result envelope unwrapping and typed decoding.
//!
//! Respects:
//! - `isError: true` -> [`McpError::ToolRefused`] (never silently deserialized as success),
//! - `structuredContent` (preferred when present),
//! - `content[].text` (first text content block parsed as JSON),
//! - strict `serde` deserialization into caller-supplied types so renamed/missing required fields
//!   surface as [`ProtocolError::InvalidToolResult`].

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{McpError, ProtocolError, ToolRefusedError};

/// The `result` object returned by an MCP `tools/call` invocation.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolCallResult {
    /// Content blocks returned by the tool (text, images, resources, or custom types).
    #[serde(default)]
    pub content: Vec<ContentBlock>,
    /// Optional structured JSON result defined by MCP.
    #[serde(default)]
    pub structured_content: Option<Value>,
    /// `true` when the tool itself failed or refused the invocation.
    #[serde(default)]
    pub is_error: bool,
}

/// A single entry in [`ToolCallResult::content`].
///
/// Unknown fields are preserved in `extra` so servers can add block types (for example `image`,
/// `audio`, or `resource`) without breaking deserialization.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ContentBlock {
    /// Optional block discriminator (`"text"`, `"image"`, `"resource"`, ...).
    #[serde(rename = "type", default)]
    pub kind: Option<String>,
    /// Text payload when `type` is `"text"` (or omitted).
    #[serde(default)]
    pub text: Option<String>,
    /// Additional block fields preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl ContentBlock {
    /// Returns `true` when this block is a text block (`type` is `"text"` or omitted).
    pub fn is_text(&self) -> bool {
        self.kind.as_deref().is_none_or(|kind| kind == "text")
    }
}

/// Deserializes a JSON-RPC `result` value into a [`ToolCallResult`] envelope.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidToolResult`] when `value` is not a valid MCP tool-call result
/// object.
pub fn parse_tool_result(value: Value) -> Result<ToolCallResult, ProtocolError> {
    serde_json::from_value(value).map_err(|err| ProtocolError::InvalidToolResult {
        reason: err.to_string(),
    })
}

/// Returns the concatenated text of all text content blocks in `result`, joined by `\n`, or
/// `None` if no text block is present.
pub fn extract_tool_text(result: &ToolCallResult) -> Option<String> {
    let parts: Vec<&str> = result
        .content
        .iter()
        .filter(|block| block.is_text())
        .filter_map(|block| block.text.as_deref())
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n"))
    }
}

/// Extracts a JSON [`Value`] from a [`ToolCallResult`].
///
/// Precedence:
/// 1. If `is_error` is `true`, returns [`McpError::ToolRefused`].
/// 2. If `structured_content` is `Some`, returns a clone of it.
/// 3. Otherwise finds the first text content block and parses it as JSON.
///
/// # Errors
///
/// Returns [`McpError::ToolRefused`] on `isError: true`, or
/// [`McpError::Protocol`] with [`ProtocolError::InvalidToolResult`] when no JSON payload exists
/// or the text block is not valid JSON.
pub fn extract_tool_json(result: &ToolCallResult) -> Result<Value, McpError> {
    if result.is_error {
        return Err(McpError::ToolRefused(refusal_from_result(result)));
    }
    if let Some(structured) = &result.structured_content {
        return Ok(structured.clone());
    }
    let text = result
        .content
        .iter()
        .find(|block| block.is_text() && block.text.is_some())
        .and_then(|block| block.text.as_deref())
        .ok_or_else(|| {
            McpError::Protocol(ProtocolError::InvalidToolResult {
                reason: "tool result contains neither structuredContent nor text content"
                    .to_owned(),
            })
        })?;
    serde_json::from_str(text).map_err(|err| {
        McpError::Protocol(ProtocolError::InvalidToolResult {
            reason: err.to_string(),
        })
    })
}

/// Unwraps a [`ToolCallResult`] into a strongly typed `T`.
///
/// # Errors
///
/// Returns [`McpError::ToolRefused`] on `isError: true`, or [`McpError::Protocol`] with
/// [`ProtocolError::InvalidToolResult`] if the payload is missing, invalid JSON, or fails to
/// deserialize into `T`.
pub fn decode_tool_result<T: DeserializeOwned>(result: &ToolCallResult) -> Result<T, McpError> {
    let value = extract_tool_json(result)?;
    serde_json::from_value(value).map_err(|err| {
        McpError::Protocol(ProtocolError::InvalidToolResult {
            reason: err.to_string(),
        })
    })
}

fn refusal_from_result(result: &ToolCallResult) -> ToolRefusedError {
    if let Some(structured) = &result.structured_content
        && let Some(err) = refusal_from_value(structured, None)
    {
        return err;
    }
    if let Some(text) = extract_tool_text(result) {
        if let Ok(value) = serde_json::from_str::<Value>(&text)
            && let Some(err) = refusal_from_value(&value, Some(text.clone()))
        {
            return err;
        }
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            return ToolRefusedError::new(None, trimmed.to_owned(), Some(text));
        }
    }
    ToolRefusedError::new(None, "tool refused the call", None)
}

fn refusal_from_value(value: &Value, raw_text: Option<String>) -> Option<ToolRefusedError> {
    let obj = value.as_object()?;
    let code = obj
        .get("code")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let message = obj
        .get("message")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    match (code, message) {
        (Some(code), Some(message)) => Some(ToolRefusedError::new(Some(code), message, raw_text)),
        (Some(code), None) => Some(ToolRefusedError::new(None, code, raw_text)),
        (None, Some(message)) => Some(ToolRefusedError::new(None, message, raw_text)),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct SumOutput {
        sum: i64,
    }

    #[test]
    fn prefers_structured_content_over_text_block() {
        let result = parse_tool_result(json!({
            "structuredContent": { "sum": 42 },
            "content": [{ "type": "text", "text": "{\"sum\": 0}" }],
        }))
        .unwrap();
        let out: SumOutput = decode_tool_result(&result).unwrap();
        assert_eq!(out, SumOutput { sum: 42 });
    }

    #[test]
    fn skips_non_text_blocks_and_parses_first_text_json() {
        let result = parse_tool_result(json!({
            "content": [
                { "type": "image", "mimeType": "image/png", "data": "AA==" },
                { "type": "text", "text": "{\"sum\":7}" }
            ]
        }))
        .unwrap();
        let out: SumOutput = decode_tool_result(&result).unwrap();
        assert_eq!(out, SumOutput { sum: 7 });
        assert_eq!(extract_tool_text(&result).as_deref(), Some("{\"sum\":7}"));
    }

    #[test]
    fn maps_is_error_to_tool_refused() {
        let json_refusal = parse_tool_result(json!({
            "isError": true,
            "content": [{
                "type": "text",
                "text": "{\"code\":\"not_found\",\"message\":\"Unknown record\"}"
            }]
        }))
        .unwrap();
        let err = decode_tool_result::<SumOutput>(&json_refusal).unwrap_err();
        match err {
            McpError::ToolRefused(refused) => {
                assert_eq!(refused.code.as_deref(), Some("not_found"));
                assert_eq!(refused.message, "Unknown record");
                assert_eq!(refused.to_string(), "not_found: Unknown record");
            }
            other => panic!("expected ToolRefused, got {other:?}"),
        }

        let bare = parse_tool_result(json!({ "isError": true })).unwrap();
        assert!(matches!(
            extract_tool_json(&bare),
            Err(McpError::ToolRefused(_))
        ));
    }

    #[test]
    fn rejects_missing_required_field_as_protocol_error() {
        let result = parse_tool_result(json!({
            "structuredContent": { "total": 42 }
        }))
        .unwrap();
        let err = decode_tool_result::<SumOutput>(&result).unwrap_err();
        assert!(matches!(
            err,
            McpError::Protocol(ProtocolError::InvalidToolResult { .. })
        ));
    }
}
