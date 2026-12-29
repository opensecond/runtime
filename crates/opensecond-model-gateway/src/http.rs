//! Pluggable zero-I/O HTTP transport seam and deterministic test double.
//!
//! Callers implement [`HttpTransport`] over their own HTTP client (`reqwest`, `hyper`, `ureq`,
//! etc.). A transport **must not** follow redirects to another host because requests carry API
//! keys or bearer tokens.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use serde_json::Value;

use crate::error::TransportError;

/// HTTP methods used by model gateway probes and bridges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
    /// `DELETE`.
    Delete,
}

impl Method {
    /// Method name as sent on the wire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Delete => "DELETE",
        }
    }
}

/// One HTTP request, fully built.
///
/// `Debug` redacts `authorization` and `x-api-key` headers (case-insensitively) and omits the raw
/// body contents, printing only its byte length.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// HTTP method.
    pub method: Method,
    /// Absolute URL.
    pub url: String,
    /// Headers in send order.
    pub headers: Vec<(String, String)>,
    /// Optional UTF-8 request body.
    pub body: Option<String>,
}

impl HttpRequest {
    /// Constructs a `GET` request without a body.
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: Method::Get,
            url: url.into(),
            headers: Vec::new(),
            body: None,
        }
    }

    /// Constructs a `POST` request with a UTF-8 body.
    pub fn post(url: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            method: Method::Post,
            url: url.into(),
            headers: Vec::new(),
            body: Some(body.into()),
        }
    }

    /// Appends a header pair in send order.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Appends an `authorization: Bearer <token>` header.
    #[must_use]
    pub fn with_bearer(self, token: &str) -> Self {
        self.with_header("authorization", format!("Bearer {token}"))
    }

    /// Returns the first header value matching `name` (case-insensitive).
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
                if is_secret_header(key) {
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

fn is_secret_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization") || name.eq_ignore_ascii_case("x-api-key")
}

/// One HTTP response returned by an [`HttpTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response headers.
    pub headers: Vec<(String, String)>,
    /// Raw response body bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Builds a response with a status code and UTF-8 body.
    pub fn new(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into().into_bytes(),
        }
    }

    /// Attaches a response header.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Returns the first header matching `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Returns `true` when `status` is in `200..300`.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Decodes the body as lossy UTF-8.
    pub fn text(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.body)
    }

    /// Parses the body as JSON.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] when the body is not valid JSON.
    pub fn json(&self) -> Result<Value, serde_json::Error> {
        serde_json::from_slice(&self.body)
    }
}

/// Sends HTTP requests without coupling this crate to an async runtime or HTTP client.
///
/// Implementations **must not** follow redirects across hosts, because requests carry provider
/// credentials.
pub trait HttpTransport: Send + Sync {
    /// Sends `request` and returns its raw response regardless of HTTP status.
    fn send(
        &self,
        request: HttpRequest,
    ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send;
}

#[derive(Debug)]
struct Route {
    method: Method,
    match_target: String,
    answers: VecDeque<Result<HttpResponse, TransportError>>,
}

/// Scripted [`HttpTransport`] for deterministic tests and examples.
///
/// Routes match on HTTP method and URL path (or full URL/path+query when the route contains `?`).
/// Each route pops responses in order and repeats its last response once exhausted. Requests
/// matching no route fail with [`TransportError::UnexpectedCall`].
#[derive(Debug, Default)]
pub struct MockTransport {
    routes: Mutex<Vec<Route>>,
    recorded: Mutex<Vec<HttpRequest>>,
}

impl MockTransport {
    /// Creates an empty mock transport.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a response for requests matching `method` and `path`.
    pub fn on(&self, method: Method, path: &str, status: u16, body: impl Into<String>) -> &Self {
        self.push(method, path, Ok(HttpResponse::new(status, body)))
    }

    /// Registers a transport error for requests matching `method` and `path`.
    pub fn on_error(&self, method: Method, path: &str, error: TransportError) -> &Self {
        self.push(method, path, Err(error))
    }

    fn push(
        &self,
        method: Method,
        match_target: &str,
        answer: Result<HttpResponse, TransportError>,
    ) -> &Self {
        let mut routes = lock(&self.routes);
        if let Some(route) = routes
            .iter_mut()
            .find(|r| r.method == method && r.match_target == match_target)
        {
            route.answers.push_back(answer);
        } else {
            routes.push(Route {
                method,
                match_target: match_target.to_owned(),
                answers: VecDeque::from([answer]),
            });
        }
        self
    }

    /// Returns a snapshot of every request received so far.
    pub fn requests(&self) -> Vec<HttpRequest> {
        lock(&self.recorded).clone()
    }
}

impl HttpTransport for MockTransport {
    fn send(
        &self,
        request: HttpRequest,
    ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send {
        lock(&self.recorded).push(request.clone());
        let path_with_query = extract_path_and_query(&request.url);
        let path_only = path_with_query.split('?').next().unwrap_or(path_with_query);

        let result = {
            let mut routes = lock(&self.routes);
            routes
                .iter_mut()
                .find(|route| {
                    route.method == request.method
                        && if route.match_target.contains('?') {
                            route.match_target == request.url
                                || route.match_target == path_with_query
                        } else {
                            route.match_target == request.url || route.match_target == path_only
                        }
                })
                .and_then(|route| next_answer(&mut route.answers))
                .unwrap_or_else(|| {
                    Err(TransportError::UnexpectedCall {
                        method: request.method.as_str(),
                        url: request.url,
                    })
                })
        };
        std::future::ready(result)
    }
}

fn next_answer<T: Clone>(queue: &mut VecDeque<T>) -> Option<T> {
    if queue.len() > 1 {
        queue.pop_front()
    } else {
        queue.front().cloned()
    }
}

fn extract_path_and_query(url: &str) -> &str {
    let after_scheme = url.find("://").map_or(url, |idx| &url[idx + 3..]);
    after_scheme
        .find('/')
        .map_or("/", |idx| &after_scheme[idx..])
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runs a future to completion on the current thread without requiring an async runtime.
///
/// ```
/// use opensecond_model_gateway::http::block_on;
///
/// assert_eq!(block_on(async { 40 + 2 }), 42);
/// ```
pub fn block_on<F: Future>(future: F) -> F::Output {
    struct Unpark(Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = pin!(future);
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::park(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_request_debug_redacts_secret_headers_and_body() {
        let req = HttpRequest::post("https://api.example.com/v1/models", "{\"secret\":\"val\"}")
            .with_header("Authorization", "Bearer sk-super-secret")
            .with_header("X-Api-Key", "sk-ant-another-secret")
            .with_header("anthropic-version", "2023-06-01");
        let debug = format!("{req:?}");
        assert!(!debug.contains("sk-super-secret"));
        assert!(!debug.contains("sk-ant-another-secret"));
        assert!(!debug.contains("secret\":\"val"));
        assert!(debug.contains("anthropic-version"));
        assert!(debug.contains("<redacted>"));
        assert!(debug.contains("body_bytes"));
    }

    #[test]
    fn mock_transport_matches_paths_and_records_requests() {
        let mock = MockTransport::new();
        mock.on(Method::Get, "/v1/models", 200, r#"{"data":[]}"#);
        let resp = block_on(mock.send(HttpRequest::get(
            "https://api.example.com/v1/models?limit=10",
        )))
        .unwrap();
        assert_eq!(resp.status, 200);
        assert!(resp.is_success());
        assert_eq!(mock.requests().len(), 1);

        let err =
            block_on(mock.send(HttpRequest::get("https://api.example.com/unknown"))).unwrap_err();
        assert!(matches!(err, TransportError::UnexpectedCall { .. }));
    }
}
