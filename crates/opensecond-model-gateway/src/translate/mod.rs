//! Wire translation between Anthropic Messages and `OpenAI` Chat Completions.
//!
//! Submodules follow the lifecycle of a single model turn:
//!
//! 1. [`request`] — converts an Anthropic [`MessagesRequest`] into a Chat Completions JSON body
//!    and records any rewritten tool names in [`ToolNames`].
//! 2. [`reply`] — converts a non-streaming Chat Completions JSON response back into an Anthropic
//!    Messages object, mapping `finish_reason`, `usage`, and tool-call arguments.
//! 3. [`stream`] — incrementally translates chunked `OpenAI` SSE bytes into Anthropic SSE
//!    [`SseEvent`]s via [`StreamTranslator`].

pub mod reply;
pub mod request;
pub mod stream;

pub use reply::{
    ReplyOptions, parse_tool_input, stop_reason, tool_call_id, translate_reply,
    translate_reply_with_options, translate_usage,
};
pub use request::{
    Block, Content, Dialect, MAX_STOP_SEQUENCES, MAX_TOOL_NAME_LEN, Message, MessagesRequest, Role,
    Source, Tool, ToolChoice, ToolNames, encode_image_data_url, estimate_tokens, translate_request,
};
pub use stream::{SseEvent, StreamTranslator};
