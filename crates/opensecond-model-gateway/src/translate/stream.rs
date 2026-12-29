//! Incremental `OpenAI` SSE stream to Anthropic Messages SSE event translator.
//!
//! [`StreamTranslator`] accepts arbitrary byte slices cut at any boundary (including mid-line and
//! mid-UTF-8 character) and emits well-ordered Anthropic [`SseEvent`]s:
//!
//! 1. `message_start` followed by `ping` from [`StreamTranslator::start`].
//! 2. Optional `thinking` block (`thinking_delta`) for `reasoning_content` / `reasoning` deltas
//!    when [`StreamTranslator::with_forward_reasoning`] is enabled (disabled by default for strict
//!    signature compatibility).
//! 3. Contiguous `text` blocks (`text_delta`) for `delta.content`.
//! 4. Sequential `tool_use` blocks (`input_json_delta`) for `delta.tool_calls`, buffering any
//!    arguments that arrive before the call's name.
//! 5. `content_block_stop` whenever a block closes, followed on `[DONE]` (or EOF after a
//!    `finish_reason`) by `message_delta` (stop reason + usage) and `message_stop`.
//!
//! Interleaved tool calls (arguments arriving after a different block has opened), unnamed tool
//! calls at stream end, mid-stream error payloads, and premature EOF emit a terminal `error`
//! event and never emit `message_stop`.

use serde_json::{Value, json};

use super::reply::{stop_reason, tool_call_id, translate_usage};
use super::request::ToolNames;

/// One event in an Anthropic Messages SSE stream.
#[derive(Clone, Debug, PartialEq)]
pub struct SseEvent {
    /// SSE event name (`event:`), mirrored in `data.type`.
    pub name: &'static str,
    /// JSON event payload.
    pub data: Value,
}

impl SseEvent {
    fn new(name: &'static str, mut data: Value) -> Self {
        if let Value::Object(fields) = &mut data {
            fields.insert("type".to_owned(), json!(name));
        }
        Self { name, data }
    }

    /// Builds an `error` event with the given Anthropic error `kind` and `message`.
    pub fn error(kind: &str, message: &str) -> Self {
        Self::new(
            "error",
            json!({ "error": { "type": kind, "message": message } }),
        )
    }

    /// Builds a `ping` keepalive event.
    pub fn ping() -> Self {
        Self::new("ping", json!({}))
    }

    /// Serializes this event into wire SSE framing (`event: <name>\ndata: <json>\n\n`).
    pub fn to_sse(&self) -> String {
        format!("event: {}\ndata: {}\n\n", self.name, self.data)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CallKey {
    Index(u64),
    Id(String),
}

#[derive(Debug)]
struct CallState {
    key: CallKey,
    id: String,
    name: Option<String>,
    pending_args: String,
    block_index: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpenBlock {
    Thinking(usize),
    Text(usize),
    Call(usize, usize),
}

/// State machine translating one streamed Chat Completions response into Anthropic SSE events.
#[derive(Debug)]
pub struct StreamTranslator {
    id: String,
    model: String,
    names: ToolNames,
    forward_reasoning: bool,
    buffer: Vec<u8>,
    next_block: usize,
    open: Option<OpenBlock>,
    calls: Vec<CallState>,
    finish_reason: Option<String>,
    usage: Option<Value>,
    done: bool,
}

impl StreamTranslator {
    /// Creates a translator for message `id` and `model`, reversing rewritten tool names through
    /// `names`.
    ///
    /// By default, `reasoning_content` deltas are dropped to match Anthropic's signed thinking
    /// block contract; opt in with [`Self::with_forward_reasoning`].
    pub fn new(id: String, model: String, names: ToolNames) -> Self {
        Self {
            id,
            model,
            names,
            forward_reasoning: false,
            buffer: Vec::new(),
            next_block: 0,
            open: None,
            calls: Vec::new(),
            finish_reason: None,
            usage: None,
            done: false,
        }
    }

    /// Controls whether `reasoning_content` / `reasoning` deltas are emitted as `thinking`
    /// content blocks with `thinking_delta` events.
    #[must_use]
    pub fn with_forward_reasoning(mut self, forward: bool) -> Self {
        self.forward_reasoning = forward;
        self
    }

    /// Returns `true` once the stream has reached `message_stop` or a terminal `error`.
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Emits the initial `message_start` and `ping` events for this stream.
    pub fn start(&self) -> Vec<SseEvent> {
        vec![
            SseEvent::new(
                "message_start",
                json!({
                    "message": {
                        "id": self.id,
                        "type": "message",
                        "role": "assistant",
                        "model": self.model,
                        "content": [],
                        "stop_reason": null,
                        "stop_sequence": null,
                        "usage": translate_usage(None),
                    }
                }),
            ),
            SseEvent::ping(),
        ]
    }

    /// Feeds the next raw byte slice from the upstream SSE stream.
    ///
    /// Arbitrary framing boundaries (including split multi-byte UTF-8 sequences and `\r\n` line
    /// endings) are buffered until a complete `\n`-terminated line arrives.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<SseEvent> {
        if self.done {
            return Vec::new();
        }
        let mut events = Vec::new();
        self.buffer.extend_from_slice(bytes);
        while !self.done
            && let Some(end) = self.buffer.iter().position(|&b| b == b'\n')
        {
            let line: Vec<u8> = self.buffer.drain(..=end).collect();
            let decoded = String::from_utf8_lossy(&line);
            self.process_line(decoded.trim_end_matches(['\r', '\n']), &mut events);
        }
        events
    }

    /// Flushes any trailing buffered line at EOF and closes the message (or emits an `error`
    /// event if the endpoint never sent a `finish_reason`).
    pub fn end(&mut self) -> Vec<SseEvent> {
        if self.done {
            return Vec::new();
        }
        let rest = std::mem::take(&mut self.buffer);
        let mut events = Vec::new();
        if !rest.is_empty() {
            let decoded = String::from_utf8_lossy(&rest).into_owned();
            self.process_line(decoded.trim_end_matches(['\r', '\n']), &mut events);
        }
        if self.done {
            return events;
        }
        if self.finish_reason.is_none() {
            events.push(self.fail(
                "api_error",
                "The model's endpoint stopped sending before it finished its answer.",
            ));
            return events;
        }
        self.close(&mut events);
        events
    }

    /// Marks the stream as finished and returns a terminal `error` event.
    pub fn fail(&mut self, kind: &str, message: &str) -> SseEvent {
        self.done = true;
        SseEvent::error(kind, message)
    }

    fn process_line(&mut self, line: &str, events: &mut Vec<SseEvent>) {
        let Some(data) = line.strip_prefix("data:").map(str::trim_start) else {
            return;
        };
        if data == "[DONE]" {
            self.close(events);
            return;
        }
        let Ok(chunk) = serde_json::from_str::<Value>(data) else {
            return;
        };
        if let Some(error) = chunk.get("error").filter(|err| !err.is_null()) {
            let said = error
                .get("message")
                .and_then(Value::as_str)
                .map_or_else(|| error.to_string(), str::to_owned);
            let kind = if said.to_lowercase().contains("rate limit") {
                "rate_limit_error"
            } else {
                "api_error"
            };
            let message = format!("The model's endpoint sent an error: {said}");
            events.push(self.fail(kind, &message));
            return;
        }
        if let Some(usage) = chunk.get("usage").filter(|u| u.is_object()) {
            self.usage = Some(usage.clone());
        }
        let Some(choice) = chunk.pointer("/choices/0") else {
            return;
        };
        if let Some(delta) = choice.get("delta") {
            if self.forward_reasoning
                && let Some(reasoning) = delta
                    .get("reasoning_content")
                    .or_else(|| delta.get("reasoning"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            {
                self.push_thinking(reasoning, events);
            }
            if let Some(text) = delta
                .get("content")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                self.push_text(text, events);
            }
            for piece in delta
                .get("tool_calls")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice)
            {
                self.push_call(piece, events);
                if self.done {
                    return;
                }
            }
        }
        if let Some(finish) = choice.get("finish_reason").and_then(Value::as_str) {
            self.finish_reason = Some(finish.to_owned());
        }
    }

    fn push_thinking(&mut self, thinking: &str, events: &mut Vec<SseEvent>) {
        let index = if let Some(OpenBlock::Thinking(index)) = self.open {
            index
        } else {
            let index = self.begin_block(events);
            self.open = Some(OpenBlock::Thinking(index));
            events.push(SseEvent::new(
                "content_block_start",
                json!({
                    "index": index,
                    "content_block": { "type": "thinking", "thinking": "" },
                }),
            ));
            index
        };
        events.push(SseEvent::new(
            "content_block_delta",
            json!({
                "index": index,
                "delta": { "type": "thinking_delta", "thinking": thinking },
            }),
        ));
    }

    fn push_text(&mut self, text: &str, events: &mut Vec<SseEvent>) {
        let index = if let Some(OpenBlock::Text(index)) = self.open {
            index
        } else {
            let index = self.begin_block(events);
            self.open = Some(OpenBlock::Text(index));
            events.push(SseEvent::new(
                "content_block_start",
                json!({
                    "index": index,
                    "content_block": { "type": "text", "text": "" },
                }),
            ));
            index
        };
        events.push(SseEvent::new(
            "content_block_delta",
            json!({
                "index": index,
                "delta": { "type": "text_delta", "text": text },
            }),
        ));
    }

    fn push_call(&mut self, piece: &Value, events: &mut Vec<SseEvent>) {
        let id = piece
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let key = match (piece.get("index").and_then(Value::as_u64), id) {
            (Some(index), _) => Some(CallKey::Index(index)),
            (None, Some(id)) => Some(CallKey::Id(id.to_owned())),
            (None, None) => None,
        };
        let known = match &key {
            Some(key) => self.calls.iter().position(|c| c.key == *key),
            None => self.calls.len().checked_sub(1),
        };
        let at = if let Some(at) = known {
            at
        } else {
            let index = self.calls.len();
            self.calls.push(CallState {
                key: key.unwrap_or(CallKey::Index(u64::MAX)),
                id: id.map_or_else(|| tool_call_id(&self.id, index), str::to_owned),
                name: None,
                pending_args: String::new(),
                block_index: None,
            });
            index
        };

        let name = piece.pointer("/function/name").and_then(Value::as_str);
        let arguments = piece
            .pointer("/function/arguments")
            .and_then(Value::as_str)
            .unwrap_or_default();

        let call = &mut self.calls[at];
        if call.name.is_none()
            && let Some(name) = name.filter(|s| !s.is_empty())
        {
            call.name = Some(name.to_owned());
        }

        match (call.block_index, self.open) {
            (Some(block), Some(OpenBlock::Call(open_at, _))) if open_at == at => {
                if !arguments.is_empty() {
                    events.push(input_json_delta(block, arguments));
                }
            }
            (Some(_), _) => {
                events.push(self.fail(
                    "api_error",
                    "The model's endpoint interleaved two tool calls, which the OpenAI bridge can't pass on.",
                ));
            }
            (None, _) => {
                call.pending_args.push_str(arguments);
                if call.name.is_some() {
                    self.begin_call(at, events);
                }
            }
        }
    }

    fn begin_call(&mut self, at: usize, events: &mut Vec<SseEvent>) {
        let index = self.begin_block(events);
        self.open = Some(OpenBlock::Call(at, index));
        let call = &mut self.calls[at];
        call.block_index = Some(index);
        let name = self
            .names
            .original(call.name.as_deref().unwrap_or_default());
        events.push(SseEvent::new(
            "content_block_start",
            json!({
                "index": index,
                "content_block": {
                    "type": "tool_use",
                    "id": call.id,
                    "name": name,
                    "input": {},
                },
            }),
        ));
        let pending = std::mem::take(&mut call.pending_args);
        if !pending.is_empty() {
            events.push(input_json_delta(index, &pending));
        }
    }

    fn begin_block(&mut self, events: &mut Vec<SseEvent>) -> usize {
        self.stop_open(events);
        let index = self.next_block;
        self.next_block += 1;
        index
    }

    fn stop_open(&mut self, events: &mut Vec<SseEvent>) {
        if let Some(
            OpenBlock::Thinking(index) | OpenBlock::Text(index) | OpenBlock::Call(_, index),
        ) = self.open.take()
        {
            events.push(SseEvent::new(
                "content_block_stop",
                json!({ "index": index }),
            ));
        }
    }

    fn close(&mut self, events: &mut Vec<SseEvent>) {
        if self.calls.iter().any(|call| call.name.is_none()) {
            events.push(self.fail(
                "api_error",
                "The model's endpoint sent a tool call without a name.",
            ));
            return;
        }
        self.stop_open(events);
        self.done = true;
        let reason = stop_reason(self.finish_reason.as_deref(), !self.calls.is_empty());
        events.push(SseEvent::new(
            "message_delta",
            json!({
                "delta": { "stop_reason": reason, "stop_sequence": null },
                "usage": translate_usage(self.usage.as_ref()),
            }),
        ));
        events.push(SseEvent::new("message_stop", json!({})));
    }
}

fn input_json_delta(index: usize, partial_json: &str) -> SseEvent {
    SseEvent::new(
        "content_block_delta",
        json!({
            "index": index,
            "delta": { "type": "input_json_delta", "partial_json": partial_json },
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(delta: &Value, finish: Option<&str>) -> String {
        let body = json!({
            "id": "chatcmpl-1",
            "object": "chat.completion.chunk",
            "choices": [{ "index": 0, "delta": delta, "finish_reason": finish }],
        });
        format!("data: {body}\n\n")
    }

    fn usage_chunk(prompt: u64, completion: u64) -> String {
        let body = json!({
            "choices": [],
            "usage": { "prompt_tokens": prompt, "completion_tokens": completion },
        });
        format!("data: {body}\n\n")
    }

    fn run(stream: &str, step: usize) -> Vec<SseEvent> {
        let mut translator = StreamTranslator::new(
            "msg_t".to_owned(),
            "gpt-test".to_owned(),
            ToolNames::default(),
        );
        let mut events = translator.start();
        for piece in stream.as_bytes().chunks(step) {
            events.extend(translator.feed(piece));
        }
        events.extend(translator.end());
        events
    }

    fn pairs(events: &[SseEvent]) -> Vec<(String, Value)> {
        events
            .iter()
            .map(|event| {
                let mut data = event.data.clone();
                if let Value::Object(fields) = &mut data {
                    assert_eq!(fields.remove("type"), Some(json!(event.name)));
                }
                (event.name.to_owned(), data)
            })
            .collect()
    }

    fn parsed(lines: &[&str]) -> Vec<(String, Value)> {
        lines
            .iter()
            .map(|line| {
                let (name, data) = line.split_once(' ').unwrap();
                (name.to_owned(), serde_json::from_str(data).unwrap())
            })
            .collect()
    }

    fn assembled(events: &[SseEvent]) -> (String, Vec<(String, String, Value)>) {
        let mut text = String::new();
        let mut calls: Vec<(String, String, String)> = Vec::new();
        for event in events {
            match (event.name, event.data["delta"]["type"].as_str()) {
                ("content_block_start", _) if event.data["content_block"]["type"] == "tool_use" => {
                    let block = &event.data["content_block"];
                    calls.push((
                        block["id"].as_str().unwrap().to_owned(),
                        block["name"].as_str().unwrap().to_owned(),
                        String::new(),
                    ));
                }
                ("content_block_delta", Some("text_delta")) => {
                    text.push_str(event.data["delta"]["text"].as_str().unwrap());
                }
                ("content_block_delta", Some("input_json_delta")) => {
                    calls
                        .last_mut()
                        .unwrap()
                        .2
                        .push_str(event.data["delta"]["partial_json"].as_str().unwrap());
                }
                _ => {}
            }
        }
        let calls = calls
            .into_iter()
            .map(|(id, name, args)| (id, name, serde_json::from_str(&args).unwrap()))
            .collect();
        (text, calls)
    }

    #[test]
    fn text_streams_across_arbitrary_byte_boundaries() {
        let stream = [
            chunk(&json!({ "role": "assistant", "content": "" }), None),
            chunk(&json!({ "content": "Hel" }), None),
            chunk(&json!({ "content": "lo 🌍" }), None),
            chunk(&json!({}), Some("stop")),
            usage_chunk(11, 2),
            "data: [DONE]\n\n".to_owned(),
        ]
        .concat();
        let expected = parsed(&[
            r#"message_start {"message":{"content":[],"id":"msg_t","model":"gpt-test","role":"assistant","stop_reason":null,"stop_sequence":null,"type":"message","usage":{"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"input_tokens":0,"output_tokens":0}}}"#,
            "ping {}",
            r#"content_block_start {"content_block":{"text":"","type":"text"},"index":0}"#,
            r#"content_block_delta {"delta":{"text":"Hel","type":"text_delta"},"index":0}"#,
            r#"content_block_delta {"delta":{"text":"lo 🌍","type":"text_delta"},"index":0}"#,
            r#"content_block_stop {"index":0}"#,
            r#"message_delta {"delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"input_tokens":11,"output_tokens":2}}"#,
            "message_stop {}",
        ]);
        // Step = 1 splits every multi-byte UTF-8 character across calls.
        for step in [stream.len(), 1, 7, 64] {
            assert_eq!(pairs(&run(&stream, step)), expected, "step {step}");
        }
    }

    #[test]
    fn streams_split_tool_call_arguments_and_parallel_calls() {
        let args = r#"{"command":"ls -la","description":"List files"}"#;
        let mut stream = vec![chunk(&json!({ "content": "Looking." }), None)];
        stream.push(chunk(
            &json!({ "tool_calls": [{ "index": 0, "id": "call_1", "type": "function",
                "function": { "name": "Bash", "arguments": "" } }] }),
            None,
        ));
        for piece in args.as_bytes().chunks(5) {
            let piece = std::str::from_utf8(piece).unwrap();
            stream.push(chunk(
                &json!({ "tool_calls": [{ "index": 0, "function": { "arguments": piece } }] }),
                None,
            ));
        }
        stream.push(chunk(&json!({}), Some("tool_calls")));
        stream.push("data: [DONE]\n\n".to_owned());

        let events = run(&stream.concat(), 13);
        let (text, calls) = assembled(&events);
        assert_eq!(text, "Looking.");
        assert_eq!(
            calls,
            [(
                "call_1".to_owned(),
                "Bash".to_owned(),
                serde_json::from_str::<Value>(args).unwrap()
            )]
        );

        let parallel = [
            chunk(
                &json!({ "tool_calls": [{ "index": 0, "id": "call_a",
                    "function": { "name": "Read", "arguments": "{\"path\":" } }] }),
                None,
            ),
            chunk(
                &json!({ "tool_calls": [{ "index": 0, "function": { "arguments": "\"a.txt\"}" } }] }),
                None,
            ),
            chunk(
                &json!({ "tool_calls": [{ "index": 1, "id": "call_b",
                    "function": { "arguments": "{\"path\":" } }] }),
                None,
            ),
            chunk(
                &json!({ "tool_calls": [{ "index": 1,
                    "function": { "name": "Read", "arguments": "\"b.txt\"}" } }] }),
                None,
            ),
            chunk(&json!({}), Some("tool_calls")),
            usage_chunk(50, 20),
            "data: [DONE]\n\n".to_owned(),
        ]
        .concat();
        let (_, calls) = assembled(&run(&parallel, 9));
        assert_eq!(
            calls,
            [
                (
                    "call_a".to_owned(),
                    "Read".to_owned(),
                    json!({ "path": "a.txt" })
                ),
                (
                    "call_b".to_owned(),
                    "Read".to_owned(),
                    json!({ "path": "b.txt" })
                ),
            ]
        );
    }

    #[test]
    fn forwards_reasoning_deltas_only_when_opted_in() {
        let stream = [
            chunk(&json!({ "reasoning_content": "Let me " }), None),
            chunk(&json!({ "reasoning_content": "think." }), None),
            chunk(&json!({ "content": "42" }), None),
            chunk(&json!({}), Some("stop")),
            "data: [DONE]\n\n".to_owned(),
        ]
        .concat();

        let dropped = run(&stream, 32);
        assert!(
            dropped
                .iter()
                .all(|e| e.data["content_block"]["type"] != "thinking")
        );

        let mut translator = StreamTranslator::new(
            "msg_r".to_owned(),
            "deepseek-r1".to_owned(),
            ToolNames::default(),
        )
        .with_forward_reasoning(true);
        let mut events = translator.start();
        events.extend(translator.feed(stream.as_bytes()));
        events.extend(translator.end());

        let names: Vec<&str> = events.iter().map(|e| e.name).collect();
        assert_eq!(
            names,
            [
                "message_start",
                "ping",
                "content_block_start",
                "content_block_delta",
                "content_block_delta",
                "content_block_stop",
                "content_block_start",
                "content_block_delta",
                "content_block_stop",
                "message_delta",
                "message_stop",
            ]
        );
        assert_eq!(events[2].data["content_block"]["type"], "thinking");
        assert_eq!(events[3].data["delta"]["type"], "thinking_delta");
        assert_eq!(events[3].data["delta"]["thinking"], "Let me ");
        assert_eq!(events[4].data["delta"]["thinking"], "think.");
        assert_eq!(events[6].data["content_block"]["type"], "text");
    }

    #[test]
    fn handles_error_interleaving_unnamed_call_and_early_eof() {
        let rate_err = run(
            &format!(
                "{}data: {}\n\n",
                chunk(&json!({ "content": "Hi" }), None),
                json!({ "error": { "message": "Rate limit reached" } })
            ),
            100,
        );
        assert_eq!(rate_err.last().unwrap().name, "error");
        assert_eq!(
            rate_err.last().unwrap().data["error"]["type"],
            "rate_limit_error"
        );

        let interleaved = [
            chunk(
                &json!({ "tool_calls": [{ "index": 0, "id": "a", "function": { "name": "A" } }] }),
                None,
            ),
            chunk(
                &json!({ "tool_calls": [{ "index": 1, "id": "b", "function": { "name": "B" } }] }),
                None,
            ),
            chunk(
                &json!({ "tool_calls": [{ "index": 0, "function": { "arguments": "{}" } }] }),
                None,
            ),
            chunk(&json!({}), Some("tool_calls")),
        ]
        .concat();
        let events = run(&interleaved, 100);
        assert_eq!(events.last().unwrap().name, "error");
        assert!(events.iter().all(|e| e.name != "message_stop"));

        let unnamed = [
            chunk(
                &json!({ "tool_calls": [{ "index": 0, "id": "a", "function": { "arguments": "{}" } }] }),
                None,
            ),
            chunk(&json!({}), Some("tool_calls")),
            "data: [DONE]\n\n".to_owned(),
        ]
        .concat();
        assert_eq!(run(&unnamed, 100).last().unwrap().name, "error");

        let cut = run(&chunk(&json!({ "content": "Hal" }), None), 100);
        assert_eq!(cut.last().unwrap().name, "error");
        assert_eq!(cut.last().unwrap().data["error"]["type"], "api_error");
    }

    #[test]
    fn handles_eof_without_done_when_finish_reason_seen_and_formats_sse() {
        let stream = [
            chunk(
                &json!({ "tool_calls": [{ "id": "call_z",
                    "function": { "name": "Glob", "arguments": "{\"pattern\":\"*.rs\"}" } }] }),
                None,
            ),
            chunk(&json!({}), Some("stop")),
        ]
        .concat();
        let events = run(&stream, 1000);
        let (_, calls) = assembled(&events);
        assert_eq!(
            calls,
            [(
                "call_z".to_owned(),
                "Glob".to_owned(),
                json!({ "pattern": "*.rs" })
            )]
        );
        assert_eq!(
            events[events.len() - 2].data["delta"]["stop_reason"],
            "tool_use"
        );

        let sse = SseEvent::error("api_error", "no").to_sse();
        let data = sse
            .strip_prefix("event: error\ndata: ")
            .and_then(|rest| rest.strip_suffix("\n\n"))
            .unwrap();
        assert!(!data.contains('\n'));
        assert_eq!(
            serde_json::from_str::<Value>(data).unwrap(),
            json!({ "type": "error", "error": { "type": "api_error", "message": "no" } })
        );
    }
}
