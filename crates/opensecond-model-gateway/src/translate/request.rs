//! Anthropic Messages request to `OpenAI` Chat Completions request translation.
//!
//! | Anthropic | `OpenAI` |
//! | --- | --- |
//! | `system` (string or text blocks) | leading `system` message |
//! | user `text` and `image` blocks | `user` message (string, or multimodal `text` / `image_url` parts) |
//! | user `tool_result` blocks | preceding `tool` messages by `tool_call_id`; `is_error` prefixes `Error: `; images follow in the user message |
//! | assistant `text` and `tool_use` blocks | `assistant` message with `content` and `tool_calls` |
//! | `document` | plain text when `source.type == "text"`, explanatory note otherwise |
//! | `tools` | `function` tools with `input_schema` as `parameters` (Anthropic server tools omitted) |
//! | `tool_choice` (`auto`, `any`, `tool`, `none`) | `auto`, `required`, named function, `none`; `disable_parallel_tool_use` → `parallel_tool_calls: false` |
//! | `max_tokens` | `max_completion_tokens` for [`Dialect::OpenAi`], `max_tokens` for [`Dialect::Compatible`] |
//! | `temperature`, `top_p`, `stop_sequences` | `temperature`, `top_p`, `stop` (first [`MAX_STOP_SEQUENCES`]) |
//! | `stream` | `stream: true`, `stream_options: { include_usage: true }` |
//!
//! Anthropic-only fields (`thinking` / `redacted_thinking` blocks, `cache_control`, `top_k`,
//! `metadata`, server tools, and unknown extensions) are intentionally omitted because Chat
//! Completions endpoints do not accept them. Tool names that violate `OpenAI`'s 64-character
//! `[A-Za-z0-9_-]` rule are deterministically rewritten with a SHA-256 suffix and reversed via
//! [`ToolNames`].

use std::collections::HashMap;

use data_encoding::{BASE64, BASE64URL_NOPAD};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};

use crate::error::TranslationError;

/// Maximum number of stop sequences accepted by `OpenAI` Chat Completions.
pub const MAX_STOP_SEQUENCES: usize = 4;

/// Maximum tool name length accepted by `OpenAI` Chat Completions.
pub const MAX_TOOL_NAME_LEN: usize = 64;

/// Number of leading SHA-256 bytes encoded into a rewritten tool name suffix.
const TOOL_HASH_BYTES: usize = 6;

/// Subset of an Anthropic Messages API request translated by this gateway.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MessagesRequest {
    /// Requested model identifier.
    pub model: String,
    /// Maximum output tokens requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u64>,
    /// System prompt (plain string or content blocks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<Content>,
    /// Conversation turns.
    pub messages: Vec<Message>,
    /// Tools available to the model.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<Tool>,
    /// Tool selection strategy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_choice: Option<ToolChoice>,
    /// Sampling temperature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
    /// Nucleus sampling parameter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_p: Option<f64>,
    /// Stop sequences (truncated to [`MAX_STOP_SEQUENCES`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stop_sequences: Vec<String>,
    /// Whether the caller requested SSE streaming.
    #[serde(default)]
    pub stream: bool,
}

/// One conversation message.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Message {
    /// Sender role.
    pub role: Role,
    /// Message payload.
    pub content: Content,
}

/// Conversation message role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// End-user or tool-result turn.
    User,
    /// Model turn.
    Assistant,
}

/// Message or system-prompt content encoded as either a string or typed blocks.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Content {
    /// Plain text string.
    Text(String),
    /// Structured content blocks.
    Blocks(Vec<Block>),
}

/// Typed Anthropic content block.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Block {
    /// Plain text block.
    Text {
        /// Text content.
        text: String,
    },
    /// Inline or URL-referenced image block.
    Image {
        /// Image source.
        source: Source,
    },
    /// Attached document block.
    Document {
        /// Document source.
        source: Source,
        /// Optional display title.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
    },
    /// Tool invocation emitted by the assistant.
    ToolUse {
        /// Unique tool call identifier.
        id: String,
        /// Tool name.
        name: String,
        /// JSON input payload.
        #[serde(default)]
        input: Value,
    },
    /// Result of a prior tool invocation supplied by the user.
    ToolResult {
        /// Identifier of the matching [`Block::ToolUse`].
        tool_use_id: String,
        /// Optional result content.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content: Option<Content>,
        /// Whether the tool execution reported an error.
        #[serde(default)]
        is_error: bool,
    },
    /// Assistant reasoning block (omitted when translating outbound to Chat Completions).
    Thinking {
        /// Reasoning text.
        thinking: String,
        /// Optional Anthropic cryptographic signature.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
    },
    /// Redacted assistant reasoning block (omitted when translating outbound).
    RedactedThinking {
        /// Opaque redacted payload.
        data: String,
    },
    /// Any other block type (server tool blocks, future extensions).
    #[serde(other)]
    Other,
}

/// Source descriptor for [`Block::Image`] and [`Block::Document`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Source {
    /// Base64-encoded inline data.
    Base64 {
        /// MIME media type (for example `image/png`).
        media_type: String,
        /// Base64-encoded bytes.
        data: String,
    },
    /// Remote HTTP(S) URL.
    Url {
        /// Resource URL.
        url: String,
    },
    /// Inline plain text (documents only).
    Text {
        /// Document text.
        data: String,
    },
    /// Any unsupported source kind (for example Anthropic `file` IDs).
    #[serde(other)]
    Other,
}

/// Tool definition advertised in an Anthropic Messages request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Tool {
    /// Tool name.
    pub name: String,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional JSON Schema describing tool arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<Value>,
    /// Optional tool type (`None` or `"custom"` for user-defined tools; server tools otherwise).
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

/// Tool selection strategy requested by the caller.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToolChoice {
    /// Model chooses whether to call tools.
    Auto {
        /// Disables parallel tool calls when `true`.
        #[serde(default)]
        disable_parallel_tool_use: bool,
    },
    /// Model must call at least one tool.
    Any {
        /// Disables parallel tool calls when `true`.
        #[serde(default)]
        disable_parallel_tool_use: bool,
    },
    /// Model must call the named tool.
    Tool {
        /// Required tool name.
        name: String,
        /// Disables parallel tool calls when `true`.
        #[serde(default)]
        disable_parallel_tool_use: bool,
    },
    /// Model must not call any tool.
    None,
}

/// Target Chat Completions API dialect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Dialect {
    /// `OpenAI`'s API, which requires `max_completion_tokens`.
    OpenAi,
    /// OpenAI-compatible endpoints (vLLM, LM Studio, Groq, Together, ...), using `max_tokens`.
    Compatible,
}

/// Bidirectional map of tool names rewritten to satisfy `OpenAI`'s naming constraints.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ToolNames {
    back: HashMap<String, String>,
}

impl ToolNames {
    /// Builds the reverse lookup table for every tool definition and prior `tool_use` block in
    /// `request`.
    pub fn of(request: &MessagesRequest) -> Self {
        let called = request
            .messages
            .iter()
            .flat_map(|message| match &message.content {
                Content::Blocks(blocks) => blocks.as_slice(),
                Content::Text(_) => &[],
            })
            .filter_map(|block| match block {
                Block::ToolUse { name, .. } => Some(name.as_str()),
                _ => None,
            });
        let back = request
            .tools
            .iter()
            .map(|tool| tool.name.as_str())
            .chain(called)
            .filter_map(|name| wire_name(name).map(|sent| (sent, name.to_owned())))
            .collect();
        Self { back }
    }

    /// Returns the wire-safe tool name sent to `OpenAI`.
    pub fn sent(name: &str) -> String {
        wire_name(name).unwrap_or_else(|| name.to_owned())
    }

    /// Maps a wire tool name back to the original Anthropic tool name.
    pub fn original(&self, sent: &str) -> String {
        self.back
            .get(sent)
            .cloned()
            .unwrap_or_else(|| sent.to_owned())
    }
}

/// Encodes raw image bytes as a `data:<media_type>;base64,<payload>` URL using `data-encoding`.
pub fn encode_image_data_url(media_type: &str, raw_bytes: &[u8]) -> String {
    format!("data:{media_type};base64,{}", BASE64.encode(raw_bytes))
}

/// Translates an Anthropic [`MessagesRequest`] into a Chat Completions JSON request body for
/// `model` speaking `dialect`.
///
/// # Errors
///
/// Returns [`TranslationError::InvalidRequest`] if an image block uses an unsupported source
/// (such as an Anthropic `file` ID).
pub fn translate_request(
    request: &MessagesRequest,
    model: &str,
    dialect: Dialect,
) -> Result<Value, TranslationError> {
    let mut messages = Vec::new();
    if let Some(system) = request.system.as_ref().map(plain_text)
        && !system.is_empty()
    {
        messages.push(json!({ "role": "system", "content": system }));
    }
    for message in &request.messages {
        match message.role {
            Role::User => translate_user(&message.content, &mut messages)?,
            Role::Assistant => translate_assistant(&message.content, &mut messages),
        }
    }

    let mut body = Map::new();
    body.insert("model".to_owned(), json!(model));
    body.insert("messages".to_owned(), Value::Array(messages));

    let tools: Vec<Value> = request.tools.iter().filter_map(translate_tool).collect();
    if !tools.is_empty() {
        body.insert("tools".to_owned(), Value::Array(tools));
        if let Some(choice) = &request.tool_choice {
            let (choice_val, single) = translate_tool_choice(choice);
            body.insert("tool_choice".to_owned(), choice_val);
            if single {
                body.insert("parallel_tool_calls".to_owned(), json!(false));
            }
        }
    }

    if let Some(max) = request.max_tokens {
        let field = match dialect {
            Dialect::OpenAi => "max_completion_tokens",
            Dialect::Compatible => "max_tokens",
        };
        body.insert(field.to_owned(), json!(max));
    }
    if let Some(temperature) = request.temperature {
        body.insert("temperature".to_owned(), json!(temperature));
    }
    if let Some(top_p) = request.top_p {
        body.insert("top_p".to_owned(), json!(top_p));
    }
    if !request.stop_sequences.is_empty() {
        let stops: Vec<&String> = request
            .stop_sequences
            .iter()
            .take(MAX_STOP_SEQUENCES)
            .collect();
        body.insert("stop".to_owned(), json!(stops));
    }
    if request.stream {
        body.insert("stream".to_owned(), json!(true));
        body.insert(
            "stream_options".to_owned(),
            json!({ "include_usage": true }),
        );
    }

    Ok(Value::Object(body))
}

/// Estimates input tokens (~1 token per 4 characters of `messages` and `tools`) for
/// `/v1/messages/count_tokens`.
pub fn estimate_tokens(body: &Value) -> u64 {
    let chars = ["messages", "tools"]
        .iter()
        .filter_map(|field| body.get(field))
        .map(|val| val.to_string().chars().count())
        .sum::<usize>();
    u64::try_from(chars.div_ceil(4)).unwrap_or(u64::MAX)
}

fn wire_name(name: &str) -> Option<String> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    if !name.is_empty() && name.len() <= MAX_TOOL_NAME_LEN && name.chars().all(allowed) {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(name.as_bytes());
    let digest = hasher.finalize();
    let hash = BASE64URL_NOPAD.encode(&digest[..TOOL_HASH_BYTES]);
    let prefix_len = MAX_TOOL_NAME_LEN - hash.len() - 1;
    let kept: String = name
        .chars()
        .map(|c| if allowed(c) { c } else { '_' })
        .take(prefix_len)
        .collect();
    Some(format!("{kept}_{hash}"))
}

fn plain_text(content: &Content) -> String {
    match content {
        Content::Text(text) => text.clone(),
        Content::Blocks(blocks) => blocks
            .iter()
            .filter_map(|block| match block {
                Block::Text { text } => Some(text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n\n"),
    }
}

fn translate_user(content: &Content, out: &mut Vec<Value>) -> Result<(), TranslationError> {
    let blocks = match content {
        Content::Text(text) => {
            out.push(json!({ "role": "user", "content": text }));
            return Ok(());
        }
        Content::Blocks(blocks) => blocks,
    };

    let mut tool_messages = Vec::new();
    let mut parts = Vec::new();
    let mut shown = Vec::new();

    for block in blocks {
        match block {
            Block::Text { text } => parts.push(text_part(text)),
            Block::Image { source } => parts.push(image_part(source)?),
            Block::Document { source, title } => {
                parts.push(text_part(&translate_document(source, title.as_deref())));
            }
            Block::ToolResult {
                tool_use_id,
                content,
                is_error,
            } => {
                let (text, images) = translate_tool_result(content.as_ref())?;
                let text = if *is_error {
                    format!("Error: {text}")
                } else {
                    text
                };
                tool_messages.push(json!({
                    "role": "tool",
                    "tool_call_id": tool_use_id,
                    "content": text,
                }));
                if !images.is_empty() {
                    shown.push(text_part(&format!(
                        "The result of tool call {tool_use_id} came with {}:",
                        if images.len() == 1 {
                            "an image"
                        } else {
                            "images"
                        }
                    )));
                    shown.extend(images);
                }
            }
            Block::ToolUse { .. }
            | Block::Thinking { .. }
            | Block::RedactedThinking { .. }
            | Block::Other => {}
        }
    }

    out.extend(tool_messages);
    shown.extend(parts);
    if shown.is_empty() {
        return Ok(());
    }

    let only_text = shown.iter().all(|part| part["type"] == "text");
    let content = if only_text {
        let joined = shown
            .iter()
            .filter_map(|part| part["text"].as_str())
            .collect::<Vec<_>>()
            .join("\n\n");
        json!(joined)
    } else {
        Value::Array(shown)
    };
    out.push(json!({ "role": "user", "content": content }));
    Ok(())
}

fn translate_assistant(content: &Content, out: &mut Vec<Value>) {
    let blocks = match content {
        Content::Text(text) => {
            out.push(json!({ "role": "assistant", "content": text }));
            return;
        }
        Content::Blocks(blocks) => blocks,
    };

    let mut texts = Vec::new();
    let mut calls = Vec::new();

    for block in blocks {
        match block {
            Block::Text { text } if !text.is_empty() => texts.push(text.as_str()),
            Block::ToolUse { id, name, input } => {
                let arguments = if input.is_null() {
                    "{}".to_owned()
                } else {
                    input.to_string()
                };
                calls.push(json!({
                    "id": id,
                    "type": "function",
                    "function": {
                        "name": ToolNames::sent(name),
                        "arguments": arguments,
                    },
                }));
            }
            _ => {}
        }
    }

    if texts.is_empty() && calls.is_empty() {
        return;
    }

    let mut message = Map::new();
    message.insert("role".to_owned(), json!("assistant"));
    let text = (!texts.is_empty()).then(|| texts.join("\n\n"));
    message.insert("content".to_owned(), json!(text));
    if !calls.is_empty() {
        message.insert("tool_calls".to_owned(), Value::Array(calls));
    }
    out.push(Value::Object(message));
}

fn translate_tool_result(
    content: Option<&Content>,
) -> Result<(String, Vec<Value>), TranslationError> {
    let Some(content) = content else {
        return Ok((String::new(), Vec::new()));
    };
    let blocks = match content {
        Content::Text(text) => return Ok((text.clone(), Vec::new())),
        Content::Blocks(blocks) => blocks,
    };

    let mut texts = Vec::new();
    let mut images = Vec::new();
    for block in blocks {
        match block {
            Block::Text { text } => texts.push(text.clone()),
            Block::Image { source } => images.push(image_part(source)?),
            Block::Document { source, title } => {
                texts.push(translate_document(source, title.as_deref()));
            }
            _ => {}
        }
    }
    Ok((texts.join("\n"), images))
}

fn text_part(text: &str) -> Value {
    json!({ "type": "text", "text": text })
}

fn image_part(source: &Source) -> Result<Value, TranslationError> {
    let url = match source {
        Source::Base64 { media_type, data } => format!("data:{media_type};base64,{data}"),
        Source::Url { url } => url.clone(),
        Source::Text { .. } | Source::Other => {
            return Err(TranslationError::InvalidRequest {
                reason:
                    "An image can go through the OpenAI bridge only inline (base64) or by its URL."
                        .to_owned(),
            });
        }
    };
    Ok(json!({ "type": "image_url", "image_url": { "url": url } }))
}

fn translate_document(source: &Source, title: Option<&str>) -> String {
    let label = title.map_or_else(String::new, |t| format!(" ({t})"));
    match source {
        Source::Text { data } => format!("Document{label}:\n{data}"),
        _ => format!(
            "[A document{label} was attached here, but it can't be passed to this model through \
             the OpenAI bridge.]"
        ),
    }
}

fn translate_tool(tool: &Tool) -> Option<Value> {
    if tool.kind.as_deref().is_some_and(|kind| kind != "custom") {
        return None;
    }
    let parameters = tool
        .input_schema
        .clone()
        .unwrap_or_else(|| json!({ "type": "object" }));
    let mut function = Map::new();
    function.insert("name".to_owned(), json!(ToolNames::sent(&tool.name)));
    if let Some(description) = &tool.description {
        function.insert("description".to_owned(), json!(description));
    }
    function.insert("parameters".to_owned(), parameters);
    Some(json!({ "type": "function", "function": function }))
}

fn translate_tool_choice(choice: &ToolChoice) -> (Value, bool) {
    match choice {
        ToolChoice::Auto {
            disable_parallel_tool_use,
        } => (json!("auto"), *disable_parallel_tool_use),
        ToolChoice::Any {
            disable_parallel_tool_use,
        } => (json!("required"), *disable_parallel_tool_use),
        ToolChoice::Tool {
            name,
            disable_parallel_tool_use,
        } => (
            json!({ "type": "function", "function": { "name": ToolNames::sent(name) } }),
            *disable_parallel_tool_use,
        ),
        ToolChoice::None => (json!("none"), false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(value: Value) -> MessagesRequest {
        serde_json::from_value(value).unwrap()
    }

    fn sent(value: Value) -> Value {
        translate_request(&req(value), "gpt-test", Dialect::OpenAi).unwrap()
    }

    #[test]
    fn translates_requests_case_by_case() {
        let cases = [
            (
                json!({
                    "model": "m",
                    "max_tokens": 100,
                    "system": "Be brief.",
                    "messages": [{ "role": "user", "content": "Hi" }],
                }),
                json!({
                    "model": "gpt-test",
                    "max_completion_tokens": 100,
                    "messages": [
                        { "role": "system", "content": "Be brief." },
                        { "role": "user", "content": "Hi" },
                    ],
                }),
            ),
            (
                json!({
                    "model": "m",
                    "system": [
                        { "type": "text", "text": "One.", "cache_control": { "type": "ephemeral" } },
                        { "type": "text", "text": "Two." },
                    ],
                    "messages": [{ "role": "user", "content": [
                        { "type": "text", "text": "A" },
                        { "type": "text", "text": "B" },
                    ]}],
                    "temperature": 0.5,
                    "top_p": 0.9,
                    "top_k": 5,
                    "stop_sequences": ["1", "2", "3", "4", "5"],
                    "thinking": { "type": "enabled", "budget_tokens": 1000 },
                    "metadata": { "user_id": "u" },
                }),
                json!({
                    "model": "gpt-test",
                    "messages": [
                        { "role": "system", "content": "One.\n\nTwo." },
                        { "role": "user", "content": "A\n\nB" },
                    ],
                    "temperature": 0.5,
                    "top_p": 0.9,
                    "stop": ["1", "2", "3", "4"],
                }),
            ),
            (
                json!({
                    "model": "m",
                    "stream": true,
                    "messages": [
                        { "role": "user", "content": "List it" },
                        { "role": "assistant", "content": [
                            { "type": "thinking", "thinking": "hm", "signature": "s" },
                            { "type": "text", "text": "Listing." },
                            { "type": "tool_use", "id": "toolu_1", "name": "Bash",
                                "input": { "command": "ls" } },
                            { "type": "tool_use", "id": "toolu_2", "name": "Read", "input": {} },
                        ]},
                        { "role": "user", "content": [
                            { "type": "tool_result", "tool_use_id": "toolu_1", "content": "a.txt" },
                            { "type": "tool_result", "tool_use_id": "toolu_2", "is_error": true,
                                "content": [
                                    { "type": "text", "text": "no file" },
                                    { "type": "text", "text": "at all" },
                                ]},
                            { "type": "text", "text": "Go on." },
                        ]},
                        { "role": "assistant", "content": [
                            { "type": "redacted_thinking", "data": "x" },
                        ]},
                    ],
                }),
                json!({
                    "model": "gpt-test",
                    "stream": true,
                    "stream_options": { "include_usage": true },
                    "messages": [
                        { "role": "user", "content": "List it" },
                        { "role": "assistant", "content": "Listing.", "tool_calls": [
                            { "id": "toolu_1", "type": "function",
                                "function": { "name": "Bash", "arguments": "{\"command\":\"ls\"}" } },
                            { "id": "toolu_2", "type": "function",
                                "function": { "name": "Read", "arguments": "{}" } },
                        ]},
                        { "role": "tool", "tool_call_id": "toolu_1", "content": "a.txt" },
                        { "role": "tool", "tool_call_id": "toolu_2", "content": "Error: no file\nat all" },
                        { "role": "user", "content": "Go on." },
                    ],
                }),
            ),
        ];

        for (index, (anthropic, openai)) in cases.into_iter().enumerate() {
            assert_eq!(sent(anthropic), openai, "case {index}");
        }
    }

    #[test]
    fn translates_images_tool_result_images_and_documents() {
        let cases = [
            (
                json!({
                    "model": "m",
                    "messages": [{ "role": "user", "content": [
                        { "type": "text", "text": "What is it?" },
                        { "type": "image", "source": { "type": "base64", "media_type": "image/png",
                            "data": "iVBORw0K" } },
                        { "type": "image", "source": { "type": "url",
                            "url": "https://images.example.com/cat.png" } },
                    ]}],
                }),
                json!({
                    "model": "gpt-test",
                    "messages": [{ "role": "user", "content": [
                        { "type": "text", "text": "What is it?" },
                        { "type": "image_url", "image_url": { "url": "data:image/png;base64,iVBORw0K" } },
                        { "type": "image_url", "image_url": { "url": "https://images.example.com/cat.png" } },
                    ]}],
                }),
            ),
            (
                json!({
                    "model": "m",
                    "messages": [{ "role": "user", "content": [
                        { "type": "tool_result", "tool_use_id": "toolu_9", "content": [
                            { "type": "text", "text": "Read the image." },
                            { "type": "image", "source": { "type": "base64",
                                "media_type": "image/jpeg", "data": "/9j/" } },
                        ]},
                    ]}],
                }),
                json!({
                    "model": "gpt-test",
                    "messages": [
                        { "role": "tool", "tool_call_id": "toolu_9", "content": "Read the image." },
                        { "role": "user", "content": [
                            { "type": "text", "text": "The result of tool call toolu_9 came with an image:" },
                            { "type": "image_url", "image_url": { "url": "data:image/jpeg;base64,/9j/" } },
                        ]},
                    ],
                }),
            ),
            (
                json!({
                    "model": "m",
                    "messages": [{ "role": "user", "content": [
                        { "type": "document", "title": "notes",
                            "source": { "type": "text", "media_type": "text/plain", "data": "x = 1" } },
                        { "type": "document",
                            "source": { "type": "base64", "media_type": "application/pdf", "data": "JVBE" } },
                    ]}],
                }),
                json!({
                    "model": "gpt-test",
                    "messages": [{ "role": "user", "content":
                        "Document (notes):\nx = 1\n\n[A document was attached here, but it can't be \
                         passed to this model through the OpenAI bridge.]" }],
                }),
            ),
        ];

        for (index, (anthropic, openai)) in cases.into_iter().enumerate() {
            assert_eq!(sent(anthropic), openai, "case {index}");
        }
    }

    #[test]
    fn encodes_image_data_url_with_base64() {
        assert_eq!(
            encode_image_data_url("image/png", b"hi!"),
            "data:image/png;base64,aGkh"
        );
    }

    #[test]
    fn translates_tools_and_tool_choice() {
        let schema = json!({
            "type": "object",
            "properties": { "path": { "type": "string" } },
            "required": ["path"],
            "additionalProperties": false,
        });
        let base = |choice: Value| {
            json!({
                "model": "m",
                "messages": [{ "role": "user", "content": "x" }],
                "tool_choice": choice,
                "tools": [
                    { "name": "Read", "description": "Reads a file.", "input_schema": schema,
                        "cache_control": { "type": "ephemeral" } },
                    { "type": "web_search_20250305", "name": "web_search", "max_uses": 3 },
                    { "type": "custom", "name": "Plain" },
                ],
            })
        };
        let body = sent(base(json!({ "type": "auto" })));
        assert_eq!(
            body["tools"],
            json!([
                { "type": "function", "function": { "name": "Read",
                    "description": "Reads a file.", "parameters": schema } },
                { "type": "function", "function": { "name": "Plain",
                    "parameters": { "type": "object" } } },
            ])
        );
        assert_eq!(body["tool_choice"], "auto");
        assert_eq!(body.get("parallel_tool_calls"), None);

        for (choice, openai, single) in [
            (json!({ "type": "any" }), json!("required"), false),
            (
                json!({ "type": "auto", "disable_parallel_tool_use": true }),
                json!("auto"),
                true,
            ),
            (
                json!({ "type": "tool", "name": "Read", "disable_parallel_tool_use": true }),
                json!({ "type": "function", "function": { "name": "Read" } }),
                true,
            ),
            (json!({ "type": "none" }), json!("none"), false),
        ] {
            let body = sent(base(choice.clone()));
            assert_eq!(body["tool_choice"], openai, "{choice}");
            assert_eq!(
                body.get("parallel_tool_calls") == Some(&json!(false)),
                single,
                "{choice}"
            );
        }

        let no_tools = sent(json!({
            "model": "m",
            "tool_choice": { "type": "any" },
            "messages": [{ "role": "user", "content": "x" }],
        }));
        assert_eq!(no_tools.get("tools"), None);
        assert_eq!(no_tools.get("tool_choice"), None);
    }

    #[test]
    fn compatible_dialect_uses_max_tokens() {
        let request = req(json!({
            "model": "m",
            "max_tokens": 32_000,
            "messages": [{ "role": "user", "content": "x" }],
        }));
        let body = translate_request(&request, "local", Dialect::Compatible).unwrap();
        assert_eq!(body["max_tokens"], 32_000);
        assert_eq!(body.get("max_completion_tokens"), None);
    }

    #[test]
    fn rewrites_and_reverses_non_conforming_tool_names() {
        let long = format!("mcp__{}__search", "a-very-long-server-name".repeat(3));
        let dotted = "mcp__docs.example__find";
        let request = req(json!({
            "model": "m",
            "tools": [
                { "name": long, "input_schema": { "type": "object" } },
                { "name": "Bash", "input_schema": { "type": "object" } },
            ],
            "messages": [
                { "role": "user", "content": "x" },
                { "role": "assistant", "content": [
                    { "type": "tool_use", "id": "t1", "name": dotted, "input": {} },
                ]},
            ],
        }));
        let names = ToolNames::of(&request);
        let body = translate_request(&request, "m", Dialect::OpenAi).unwrap();
        let wire = body["tools"][0]["function"]["name"].as_str().unwrap();
        assert!(wire.len() <= MAX_TOOL_NAME_LEN, "{wire}");
        assert!(wire.starts_with("mcp__a-very-long"));
        assert_eq!(names.original(wire), long);
        assert_eq!(body["tools"][1]["function"]["name"], "Bash");
        assert_eq!(names.original("Bash"), "Bash");
        let called = body["messages"][1]["tool_calls"][0]["function"]["name"]
            .as_str()
            .unwrap();
        assert!(called.starts_with("mcp__docs_example__find_"), "{called}");
        assert_eq!(called.len(), "mcp__docs_example__find_".len() + 8);
        assert_eq!(names.original(called), dotted);
        assert_ne!(ToolNames::sent(&format!("{long}2")), wire);
    }

    #[test]
    fn rejects_file_id_image_sources() {
        let request = req(json!({
            "model": "m",
            "messages": [{ "role": "user", "content": [
                { "type": "image", "source": { "type": "file", "file_id": "file_1" } },
            ]}],
        }));
        let err = translate_request(&request, "m", Dialect::OpenAi).unwrap_err();
        assert!(matches!(err, TranslationError::InvalidRequest { .. }));
        assert!(err.to_string().contains("only inline"));
    }

    #[test]
    fn estimates_tokens_at_one_per_four_characters() {
        let body = json!({ "messages": [{ "role": "user", "content": "abcd" }] });
        let chars = body["messages"].to_string().len();
        assert_eq!(
            estimate_tokens(&body),
            u64::try_from(chars.div_ceil(4)).unwrap()
        );
        assert_eq!(estimate_tokens(&json!({})), 0);
    }
}
