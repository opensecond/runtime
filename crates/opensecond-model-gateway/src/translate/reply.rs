//! Non-streaming `OpenAI` Chat Completions reply to Anthropic Messages reply translation.
//!
//! | `finish_reason` | `stop_reason` |
//! | --- | --- |
//! | `stop` | `end_turn` (`tool_use` when the reply emitted a tool call) |
//! | `length` | `max_tokens` |
//! | `tool_calls`, `function_call` | `tool_use` |
//! | `content_filter` | `refusal` |
//! | missing / other | `end_turn`, or `tool_use` when a call was emitted |
//!
//! `stop_sequence` is always `null` because Chat Completions does not report which stop
//! sequence fired. Cached prompt tokens (`prompt_tokens_details.cached_tokens`) are subtracted
//! from `input_tokens` and reported under `cache_read_input_tokens`.
//!
//! By default (`ReplyOptions::default()`), `reasoning_content` is omitted because Anthropic
//! `thinking` blocks normally carry cryptographic signatures that Chat Completions endpoints do
//! not supply. Callers that want unsigned reasoning surfaced can opt in with
//! `ReplyOptions { include_reasoning: true }`.

use serde_json::{Value, json};

use super::request::ToolNames;

/// Options controlling non-streaming reply translation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplyOptions {
    /// Emit `reasoning_content` as an unsigned Anthropic `thinking` block when present.
    pub include_reasoning: bool,
}

/// Maps an `OpenAI` `finish_reason` to an Anthropic `stop_reason`.
pub fn stop_reason(finish: Option<&str>, called_tool: bool) -> &'static str {
    match finish {
        Some("length") => "max_tokens",
        Some("content_filter") => "refusal",
        Some("tool_calls" | "function_call") => "tool_use",
        _ if called_tool => "tool_use",
        _ => "end_turn",
    }
}

/// Converts an `OpenAI` `usage` object into Anthropic usage counters (zeros when absent).
pub fn translate_usage(usage: Option<&Value>) -> Value {
    let count = |field: &str| {
        usage
            .and_then(|u| u.get(field))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    let cached = usage
        .and_then(|u| u.pointer("/prompt_tokens_details/cached_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    json!({
        "input_tokens": count("prompt_tokens").saturating_sub(cached),
        "output_tokens": count("completion_tokens"),
        "cache_read_input_tokens": cached,
        "cache_creation_input_tokens": 0,
    })
}

/// Parses a tool call's JSON `arguments` string into an object.
///
/// Empty/whitespace strings become `{}`. Text that is not a JSON object is wrapped under
/// `{"arguments": <raw>}` so the caller's tool layer can report the argument error cleanly.
pub fn parse_tool_input(arguments: &str) -> Value {
    if arguments.trim().is_empty() {
        return json!({});
    }
    match serde_json::from_str::<Value>(arguments) {
        Ok(input @ Value::Object(_)) => input,
        _ => json!({ "arguments": arguments }),
    }
}

/// Synthesizes a deterministic Anthropic `tool_use` id when an endpoint omits the call id.
pub fn tool_call_id(message_id: &str, index: usize) -> String {
    let stripped = message_id.strip_prefix("msg_").unwrap_or(message_id);
    format!("toolu_{stripped}_{index}")
}

/// Translates a complete Chat Completions JSON response into an Anthropic Messages object using
/// default options (dropping `reasoning_content`).
pub fn translate_reply(reply: &Value, id: &str, model: &str, names: &ToolNames) -> Value {
    translate_reply_with_options(reply, id, model, names, ReplyOptions::default())
}

/// Translates a complete Chat Completions JSON response into an Anthropic Messages object using
/// explicit `options`.
pub fn translate_reply_with_options(
    reply: &Value,
    id: &str,
    model: &str,
    names: &ToolNames,
    options: ReplyOptions,
) -> Value {
    let choice = reply.pointer("/choices/0");
    let message = choice.and_then(|c| c.get("message"));
    let mut content = Vec::new();

    if options.include_reasoning
        && let Some(reasoning) = message
            .and_then(|m| m.get("reasoning_content").or_else(|| m.get("reasoning")))
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
    {
        content.push(json!({ "type": "thinking", "thinking": reasoning }));
    }

    if let Some(text) = message
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
    {
        content.push(json!({ "type": "text", "text": text }));
    }

    let calls = message
        .and_then(|m| m.get("tool_calls"))
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    for (index, call) in calls.iter().enumerate() {
        let name = call
            .pointer("/function/name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let arguments = call
            .pointer("/function/arguments")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let call_id = call
            .get("id")
            .and_then(Value::as_str)
            .filter(|cid| !cid.is_empty())
            .map_or_else(|| tool_call_id(id, index), str::to_owned);
        content.push(json!({
            "type": "tool_use",
            "id": call_id,
            "name": names.original(name),
            "input": parse_tool_input(arguments),
        }));
    }

    let finish = choice
        .and_then(|c| c.get("finish_reason"))
        .and_then(Value::as_str);

    json!({
        "id": id,
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": stop_reason(finish, !calls.is_empty()),
        "stop_sequence": null,
        "usage": translate_usage(reply.get("usage")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_finish_reasons_to_stop_reasons() {
        for (finish, called, expected) in [
            (Some("stop"), false, "end_turn"),
            (Some("stop"), true, "tool_use"),
            (Some("length"), false, "max_tokens"),
            (Some("length"), true, "max_tokens"),
            (Some("tool_calls"), true, "tool_use"),
            (Some("function_call"), true, "tool_use"),
            (Some("content_filter"), false, "refusal"),
            (None, false, "end_turn"),
            (None, true, "tool_use"),
        ] {
            assert_eq!(stop_reason(finish, called), expected, "{finish:?} {called}");
        }
    }

    #[test]
    fn translates_full_reply_dropping_reasoning_by_default() {
        let reply = json!({
            "id": "chatcmpl-1",
            "choices": [{ "index": 0, "finish_reason": "tool_calls", "message": {
                "role": "assistant",
                "content": "Looking.",
                "reasoning_content": "hm",
                "tool_calls": [
                    { "id": "call_a", "type": "function",
                        "function": { "name": "Read", "arguments": "{\"path\":\"a.txt\"}" } },
                    { "type": "function", "function": { "name": "Glob", "arguments": "" } },
                    { "id": "call_c", "type": "function",
                        "function": { "name": "Bash", "arguments": "not json" } },
                ],
            }}],
            "usage": {
                "prompt_tokens": 120,
                "completion_tokens": 30,
                "prompt_tokens_details": { "cached_tokens": 100 },
            },
        });
        let message = translate_reply(&reply, "msg_x1", "gpt-test", &ToolNames::default());
        assert_eq!(
            message,
            json!({
                "id": "msg_x1",
                "type": "message",
                "role": "assistant",
                "model": "gpt-test",
                "content": [
                    { "type": "text", "text": "Looking." },
                    { "type": "tool_use", "id": "call_a", "name": "Read",
                        "input": { "path": "a.txt" } },
                    { "type": "tool_use", "id": "toolu_x1_1", "name": "Glob", "input": {} },
                    { "type": "tool_use", "id": "call_c", "name": "Bash",
                        "input": { "arguments": "not json" } },
                ],
                "stop_reason": "tool_use",
                "stop_sequence": null,
                "usage": {
                    "input_tokens": 20,
                    "output_tokens": 30,
                    "cache_read_input_tokens": 100,
                    "cache_creation_input_tokens": 0,
                },
            })
        );

        let with_reasoning = translate_reply_with_options(
            &reply,
            "msg_x1",
            "gpt-test",
            &ToolNames::default(),
            ReplyOptions {
                include_reasoning: true,
            },
        );
        assert_eq!(
            with_reasoning["content"][0],
            json!({ "type": "thinking", "thinking": "hm" })
        );
    }

    #[test]
    fn length_finish_and_missing_usage_default_cleanly() {
        let reply = json!({
            "choices": [{
                "finish_reason": "length",
                "message": { "role": "assistant", "content": "Half" },
            }],
        });
        let message = translate_reply(&reply, "msg_2", "m", &ToolNames::default());
        assert_eq!(message["stop_reason"], "max_tokens");
        assert_eq!(
            message["content"],
            json!([{ "type": "text", "text": "Half" }])
        );
        assert_eq!(message["usage"]["input_tokens"], 0);
        assert_eq!(message["usage"]["output_tokens"], 0);
    }
}
