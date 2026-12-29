//! Pluggable HTTP seam for Streamable HTTP MCP clients.
//!
//! Callers implement [`McpHttpTransport`] over their preferred HTTP client (for example
//! `reqwest`, `hyper`, or `ureq`). Tests and walkthroughs can use [`MockTransport`].
//!
//! [`HttpRequest`]'s [`Debug`](fmt::Debug) implementation redacts `Authorization` and
//! `Proxy-Authorization` headers and prints only the byte length of `body`, keeping secrets out
//! of logs.

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::error::{ProtocolError, TransportError};
use crate::tokens::BearerToken;

/// Standard `Accept` header name.
pub const HEADER_ACCEPT: &str = "Accept";
/// Standard `Content-Type` header name.
pub const HEADER_CONTENT_TYPE: &str = "Content-Type";
/// Standard `Authorization` header name.
pub const HEADER_AUTHORIZATION: &str = "Authorization";
/// MCP Streamable HTTP session header name.
pub const HEADER_MCP_SESSION_ID: &str = "Mcp-Session-Id";
/// MCP Streamable HTTP protocol version header name.
pub const HEADER_MCP_PROTOCOL_VERSION: &str = "MCP-Protocol-Version";

/// `Accept` header value required by Streamable HTTP MCP servers.
pub const ACCEPT_JSON_OR_SSE: &str = "application/json, text/event-stream";
/// `Content-Type` header value for JSON-RPC 2.0 request bodies.
pub const CONTENT_TYPE_JSON: &str = "application/json";

/// HTTP methods used by Streamable HTTP MCP clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
    /// `DELETE`.
    Delete,
}

impl HttpMethod {
    /// Returns the method name as sent on the wire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Delete => "DELETE",
        }
    }
}

/// One outgoing HTTP request.
///
/// Its [`Debug`](fmt::Debug) implementation redacts `Authorization` and `Proxy-Authorization`
/// header values and reports only `body_bytes` instead of raw body contents.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// HTTP method.
    pub method: HttpMethod,
    /// Absolute request URL.
    pub url: String,
    /// Request headers in send order.
    pub headers: Vec<(String, String)>,
    /// Optional UTF-8 request body.
    pub body: Option<String>,
}

impl HttpRequest {
    /// Creates a `POST` request with a JSON body and `Content-Type: application/json`.
    pub fn post_json(url: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Post,
            url: url.into(),
            headers: vec![(HEADER_CONTENT_TYPE.to_owned(), CONTENT_TYPE_JSON.to_owned())],
            body: Some(body.into()),
        }
    }

    /// Appends a header to the request.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Appends an `Authorization: Bearer <token>` header using a [`BearerToken`].
    #[must_use]
    pub fn with_bearer(mut self, token: &BearerToken) -> Self {
        let value = token.header_value();
        self.headers
            .push((HEADER_AUTHORIZATION.to_owned(), value.as_str().to_owned()));
        self
    }

    /// Returns the value of the first header matching `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(key, value)| {
                if is_sensitive_header(key) {
                    (key.as_str(), "<redacted>")
                } else {
                    (key.as_str(), value.as_str())
                }
            })
            .collect();
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &headers)
            .field("body_bytes", &self.body.as_ref().map(String::len))
            .finish()
    }
}

fn is_sensitive_header(name: &str) -> bool {
    name.eq_ignore_ascii_case(HEADER_AUTHORIZATION)
        || name.eq_ignore_ascii_case("proxy-authorization")
}

/// One HTTP response returned by an [`McpHttpTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response headers in arrival order.
    pub headers: Vec<(String, String)>,
    /// Raw response body bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Creates a response with a status code and UTF-8 body.
    pub fn new(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into().into_bytes(),
        }
    }

    /// Creates a response with a status code and raw byte body.
    pub fn from_bytes(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into(),
        }
    }

    /// Appends a header to the response.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Appends multiple headers to the response.
    #[must_use]
    pub fn with_headers(mut self, headers: impl IntoIterator<Item = (String, String)>) -> Self {
        self.headers.extend(headers);
        self
    }

    /// Returns the value of the first header matching `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Returns the normalized media type from `Content-Type` (lowercased, without parameters
    /// such as `; charset=utf-8`), if present.
    pub fn media_type(&self) -> Option<String> {
        let raw = self.header(HEADER_CONTENT_TYPE)?;
        let base = raw.split(';').next()?.trim();
        if base.is_empty() {
            None
        } else {
            Some(base.to_ascii_lowercase())
        }
    }

    /// Returns `true` when `status` is in `200..300`.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Borrows the body as UTF-8 text.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::InvalidUtf8`] when the body contains invalid UTF-8 bytes.
    pub fn body_text(&self) -> Result<&str, ProtocolError> {
        std::str::from_utf8(&self.body).map_err(|_| {
            // Re-run via String::from_utf8 solely to construct a concrete FromUtf8Error
            // without exposing an extra error variant.
            String::from_utf8(self.body.clone()).err().map_or_else(
                || ProtocolError::InvalidJsonRpc {
                    reason: "response body is not valid UTF-8".to_owned(),
                },
                ProtocolError::InvalidUtf8,
            )
        })
    }
}

/// Sends HTTP requests on behalf of [`McpSessionClient`](crate::session::McpSessionClient).
///
/// Implementors should disable cross-origin redirect following when requests carry bearer tokens,
/// enforce request timeouts, and cap response body sizes before buffering into memory.
pub trait McpHttpTransport: Send + Sync {
    /// Sends `request` and returns the HTTP response regardless of status code.
    fn send(
        &self,
        request: HttpRequest,
    ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send;
}

/// A deterministic FIFO scripted [`McpHttpTransport`] for unit tests, integration tests, and
/// examples.
///
/// Each call to [`send`](McpHttpTransport::send) records the incoming [`HttpRequest`] and pops
/// the next scripted answer. If the queue is empty, it returns a [`TransportError`].
#[derive(Debug, Default)]
pub struct MockTransport {
    answers: Mutex<VecDeque<Result<HttpResponse, TransportError>>>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl MockTransport {
    /// Creates an empty mock transport.
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues an HTTP response to be returned on the next call.
    pub fn push_response(&self, response: HttpResponse) -> &Self {
        lock(&self.answers).push_back(Ok(response));
        self
    }

    /// Queues a [`TransportError`] to be returned on the next call.
    pub fn push_error(&self, error: TransportError) -> &Self {
        lock(&self.answers).push_back(Err(error));
        self
    }

    /// Consuming helper to queue an HTTP response during construction.
    #[must_use]
    pub fn with_response(self, response: HttpResponse) -> Self {
        self.push_response(response);
        self
    }

    /// Returns a snapshot of all recorded requests in send order.
    pub fn requests(&self) -> Vec<HttpRequest> {
        lock(&self.requests).clone()
    }

    /// Returns the number of requests recorded so far.
    pub fn request_count(&self) -> usize {
        lock(&self.requests).len()
    }

    /// Returns the number of scripted answers remaining in the queue.
    pub fn remaining(&self) -> usize {
        lock(&self.answers).len()
    }
}

impl McpHttpTransport for MockTransport {
    fn send(
        &self,
        request: HttpRequest,
    ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send {
        lock(&self.requests).push(request);
        let answer = lock(&self.answers)
            .pop_front()
            .unwrap_or_else(|| Err(TransportError::new("mock transport queue exhausted")));
        std::future::ready(answer)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_debug_redacts_authorization_and_body() {
        let secret = "bearer-secret-42";
        let token = BearerToken::new(secret).unwrap();
        let req = HttpRequest::post_json(
            "https://example.test/mcp",
            format!("{{\"k\":\"{secret}\"}}"),
        )
        .with_bearer(&token)
        .with_header("Proxy-Authorization", "Basic secret")
        .with_header(HEADER_MCP_PROTOCOL_VERSION, "2025-06-18");

        let debug = format!("{req:?}");
        assert!(!debug.contains(secret));
        assert!(!debug.contains("Basic secret"));
        assert!(debug.contains("<redacted>"));
        assert!(debug.contains("2025-06-18"));
        assert!(debug.contains("body_bytes"));
        assert_eq!(
            req.header("authorization"),
            Some(token.header_value().as_str())
        );
    }

    #[test]
    fn response_headers_are_case_insensitive() {
        let resp = HttpResponse::new(200, "{}")
            .with_header("content-type", "Application/JSON; charset=utf-8")
            .with_header("mCp-SeSsIoN-iD", "sess-abc");
        assert!(resp.is_success());
        assert_eq!(resp.header("MCP-SESSION-ID"), Some("sess-abc"));
        assert_eq!(resp.media_type().as_deref(), Some("application/json"));
        assert_eq!(resp.body_text().unwrap(), "{}");
    }
}
