//! Pure `text/event-stream` (SSE) frame parser for Streamable HTTP MCP responses.
//!
//! Handles `\r\n`, `\n`, and standalone `\r` line endings, optional UTF-8 BOM, comment lines
//! starting with `:`, `event:`/`id:`/`retry:` fields, single-space field-value stripping, and
//! multi-line `data:` concatenation joined by `\n`.

use serde_json::Value;

use crate::error::ProtocolError;
use crate::jsonrpc::{JsonRpcResponse, RequestId};

/// Default upper bound (8 MiB) on an SSE response payload parsed by [`parse_sse_events`].
pub const DEFAULT_MAX_SSE_BYTES: usize = 8 * 1024 * 1024;

/// A single decoded Server-Sent Event frame.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SseEvent {
    /// Optional `event:` field value.
    pub event: Option<String>,
    /// Optional `id:` field value (values containing `\0` are ignored per spec).
    pub id: Option<String>,
    /// Optional `retry:` reconnection delay in milliseconds.
    pub retry: Option<u64>,
    /// Concatenated `data:` lines joined with `\n`.
    pub data: String,
}

/// Parses a `text/event-stream` string using [`DEFAULT_MAX_SSE_BYTES`].
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidSse`] when `input` exceeds [`DEFAULT_MAX_SSE_BYTES`].
pub fn parse_sse_events(input: &str) -> Result<Vec<SseEvent>, ProtocolError> {
    parse_sse_events_with_limit(input, DEFAULT_MAX_SSE_BYTES)
}

/// Parses a `text/event-stream` string, rejecting inputs larger than `max_bytes`.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidSse`] when `input.len() > max_bytes`.
pub fn parse_sse_events_with_limit(
    input: &str,
    max_bytes: usize,
) -> Result<Vec<SseEvent>, ProtocolError> {
    if input.len() > max_bytes {
        return Err(ProtocolError::InvalidSse {
            reason: "event stream exceeds maximum size",
        });
    }

    let text = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut events = Vec::new();
    let mut event_type: Option<String> = None;
    let mut id: Option<String> = None;
    let mut retry: Option<u64> = None;
    let mut data_lines: Vec<&str> = Vec::new();

    for line in split_sse_lines(text) {
        if line.is_empty() {
            flush_event(
                &mut events,
                &mut event_type,
                &mut id,
                &mut retry,
                &mut data_lines,
            );
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        let (field, raw_value) = match line.split_once(':') {
            Some((field, rest)) => (field, rest.strip_prefix(' ').unwrap_or(rest)),
            None => (line, ""),
        };
        match field {
            "event" => event_type = Some(raw_value.to_owned()),
            "data" => data_lines.push(raw_value),
            "id" => {
                if !raw_value.contains('\0') {
                    id = Some(raw_value.to_owned());
                }
            }
            "retry" => {
                if !raw_value.is_empty()
                    && raw_value.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(ms) = raw_value.parse::<u64>()
                {
                    retry = Some(ms);
                }
            }
            _ => {}
        }
    }

    // Streamable HTTP servers occasionally close the single-response stream without a trailing
    // blank line; dispatch any buffered data frame cleanly.
    flush_event(
        &mut events,
        &mut event_type,
        &mut id,
        &mut retry,
        &mut data_lines,
    );

    Ok(events)
}

/// Scans an SSE stream for the JSON-RPC 2.0 response matching `expected_id`.
///
/// Events with an `event:` type other than `"message"` (or unset) and JSON-RPC notifications /
/// responses for other IDs are skipped.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidSse`] if the stream exceeds [`DEFAULT_MAX_SSE_BYTES`],
/// [`ProtocolError::InvalidJsonRpc`] if a candidate `"message"` event contains malformed JSON or
/// an invalid `jsonrpc` version, or [`ProtocolError::MissingResponseId`] if no event matches
/// `expected_id`.
pub fn extract_jsonrpc_from_sse(
    input: &str,
    expected_id: &RequestId,
) -> Result<JsonRpcResponse, ProtocolError> {
    let events = parse_sse_events(input)?;
    let mut first_parse_error: Option<ProtocolError> = None;

    for event in events {
        if let Some(kind) = event.event.as_deref()
            && kind != "message"
        {
            continue;
        }
        let payload = event.data.trim();
        if payload.is_empty() {
            continue;
        }
        let value: Value = match serde_json::from_str(payload) {
            Ok(value) => value,
            Err(err) => {
                if first_parse_error.is_none() {
                    first_parse_error = Some(ProtocolError::InvalidJsonRpc {
                        reason: err.to_string(),
                    });
                }
                continue;
            }
        };
        let Some(object) = value.as_object() else {
            continue;
        };
        if !object.contains_key("id") || object.contains_key("method") {
            // Skip server notifications or requests sent on the same stream.
            continue;
        }
        let response: JsonRpcResponse =
            serde_json::from_value(value).map_err(|err| ProtocolError::InvalidJsonRpc {
                reason: err.to_string(),
            })?;
        if response.id.as_ref() == Some(expected_id) {
            if let Some(version) = response.jsonrpc.as_deref()
                && version != crate::jsonrpc::JSONRPC_VERSION
            {
                return Err(ProtocolError::InvalidJsonRpc {
                    reason: format!("unsupported jsonrpc version: {version}"),
                });
            }
            return Ok(response);
        }
    }

    if let Some(err) = first_parse_error {
        return Err(err);
    }
    Err(ProtocolError::MissingResponseId {
        expected: expected_id.clone(),
    })
}

fn flush_event(
    events: &mut Vec<SseEvent>,
    event_type: &mut Option<String>,
    id: &mut Option<String>,
    retry: &mut Option<u64>,
    data_lines: &mut Vec<&str>,
) {
    if data_lines.is_empty() {
        *event_type = None;
        *retry = None;
        return;
    }
    let data = data_lines.join("\n");
    data_lines.clear();
    events.push(SseEvent {
        event: event_type.take(),
        id: id.take(),
        retry: retry.take(),
        data,
    });
}

/// Splits SSE text on `\r\n`, `\n`, or standalone `\r` without allocating.
fn split_sse_lines(input: &str) -> Vec<&str> {
    let bytes = input.as_bytes();
    let mut lines = Vec::new();
    let mut start = 0;
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'\r' => {
                lines.push(&input[start..i]);
                i += 1;
                if i < bytes.len() && bytes[i] == b'\n' {
                    i += 1;
                }
                start = i;
            }
            b'\n' => {
                lines.push(&input[start..i]);
                i += 1;
                start = i;
            }
            _ => i += 1,
        }
    }
    if start < bytes.len() {
        lines.push(&input[start..]);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_crlf_lf_cr_comments_and_multiline_data() {
        let stream = "\u{feff}: keep-alive\r\n\
            event: message\r\n\
            id: 42\r\n\
            retry: 1500\r\n\
            data: {\"jsonrpc\":\"2.0\",\r\n\
            data:\"id\":1,\"result\":{\"ok\":true}}\r\n\r\n\
            : trailing comment\r\
            event: custom\n\
            id: bad\0id\n\
            data: line-a\n\
            data:  line-b\n\n";

        let events = parse_sse_events(stream).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event.as_deref(), Some("message"));
        assert_eq!(events[0].id.as_deref(), Some("42"));
        assert_eq!(events[0].retry, Some(1500));
        assert_eq!(
            events[0].data,
            "{\"jsonrpc\":\"2.0\",\n\"id\":1,\"result\":{\"ok\":true}}"
        );
        assert_eq!(events[1].event.as_deref(), Some("custom"));
        assert_eq!(events[1].id, None);
        assert_eq!(events[1].data, "line-a\n line-b");
    }

    #[test]
    fn extracts_matching_jsonrpc_response_skipping_notifications() {
        let stream = "\
            event: message\n\
            data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":50}}\n\n\
            event: message\n\
            data: {\"jsonrpc\":\"2.0\",\"id\":99,\"result\":{\"other\":true}}\n\n\
            event: status\n\
            data: not json at all\n\n\
            event: message\n\
            data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}}\n\n";

        let resp = extract_jsonrpc_from_sse(stream, &RequestId::Number(7)).unwrap();
        assert_eq!(resp.id, Some(RequestId::Number(7)));
        assert!(resp.result.is_some());
    }

    #[test]
    fn returns_missing_id_when_not_found() {
        let stream = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n";
        let err = extract_jsonrpc_from_sse(stream, &RequestId::Number(2)).unwrap_err();
        assert!(matches!(err, ProtocolError::MissingResponseId { .. }));
    }
}
