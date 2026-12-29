//! Pluggable HTTP transport seam for APNs and FCM delivery.
//!
//! This crate opens no sockets and links no HTTP client or async runtime. Callers implement
//! [`PushHttpTransport`] over their preferred stack (`reqwest`, `hyper`, `ureq`, etc.) and use
//! [`MockTransport`] and [`block_on`] in deterministic tests and examples.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use crate::error::TransportError;

/// HTTP methods used by push delivery requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `DELETE`.
    Delete,
}

impl HttpMethod {
    /// Returns the uppercase HTTP method name as sent on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
        }
    }
}

/// One HTTP request ready for a [`PushHttpTransport`].
///
/// `Debug` redacts the `authorization` header (case-insensitive) and prints `body_bytes` rather
/// than the raw body, keeping bearer tokens and signed `JWT` assertions out of logs.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// HTTP method.
    pub method: HttpMethod,
    /// Absolute request URL.
    pub url: String,
    /// Ordered request headers.
    pub headers: Vec<(String, String)>,
    /// Optional UTF-8 request body (JSON or `application/x-www-form-urlencoded`).
    pub body: Option<String>,
}

impl HttpRequest {
    /// Returns the value of the first header matching `name` (case-insensitive).
    #[must_use]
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
                if key.eq_ignore_ascii_case("authorization") {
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

/// One HTTP response returned by a [`PushHttpTransport`].
///
/// `Debug` reports `body_bytes` instead of raw body contents so `OAuth2` token responses carrying
/// `access_token` are never accidentally printed in debug logs.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response headers.
    pub headers: Vec<(String, String)>,
    /// Raw response body bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Creates an HTTP response with `status` and a UTF-8 body.
    #[must_use]
    pub fn new(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into().into_bytes(),
        }
    }

    /// Appends a response header.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Returns the first header matching `name` (case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Returns `true` for 2xx status codes.
    #[must_use]
    pub const fn is_success(&self) -> bool {
        self.status >= 200 && self.status < 300
    }

    /// Returns the body decoded lossily as UTF-8.
    #[must_use]
    pub fn body_text(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.body)
    }
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

/// Sends HTTP requests built by the APNs and FCM codecs.
///
/// Implementations must not follow redirects to another host because requests carry bearer
/// tokens. APNs requires `HTTP/2` over TLS in production.
pub trait PushHttpTransport: Send + Sync {
    /// Sends `request` and returns the HTTP response regardless of status code.
    fn send(
        &self,
        request: HttpRequest,
    ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send;
}

/// Deterministic FIFO mock [`PushHttpTransport`] that replays scripted responses and records
/// every outbound request.
#[derive(Debug, Default)]
pub struct MockTransport {
    queue: Mutex<VecDeque<Result<HttpResponse, TransportError>>>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl MockTransport {
    /// Creates an empty mock transport.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a mock transport preloaded with `responses` in FIFO order.
    #[must_use]
    pub fn from_responses(responses: impl IntoIterator<Item = HttpResponse>) -> Self {
        let queue = responses.into_iter().map(Ok).collect();
        Self {
            queue: Mutex::new(queue),
            requests: Mutex::new(Vec::new()),
        }
    }

    /// Enqueues a scripted HTTP response.
    pub fn enqueue(&self, response: HttpResponse) {
        lock(&self.queue).push_back(Ok(response));
    }

    /// Enqueues a scripted transport error.
    pub fn enqueue_error(&self, error: TransportError) {
        lock(&self.queue).push_back(Err(error));
    }

    /// Returns a snapshot of every request sent through this transport.
    #[must_use]
    pub fn requests(&self) -> Vec<HttpRequest> {
        lock(&self.requests).clone()
    }

    /// Returns the number of scripted responses remaining in the queue.
    #[must_use]
    pub fn remaining(&self) -> usize {
        lock(&self.queue).len()
    }

    /// Clears recorded requests without touching remaining scripted responses.
    pub fn clear_requests(&self) {
        lock(&self.requests).clear();
    }
}

impl PushHttpTransport for MockTransport {
    fn send(
        &self,
        request: HttpRequest,
    ) -> impl Future<Output = Result<HttpResponse, TransportError>> + Send {
        lock(&self.requests).push(request);
        let result = lock(&self.queue)
            .pop_front()
            .unwrap_or(Err(TransportError::Exhausted));
        std::future::ready(result)
    }
}

/// Runs a future to completion on the current thread without an external async runtime.
///
/// Useful in deterministic tests and examples paired with [`MockTransport`].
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

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_debug_redacts_authorization_and_body() {
        let req = HttpRequest {
            method: HttpMethod::Post,
            url: "https://api.push.apple.com/3/device/abc".to_owned(),
            headers: vec![
                (
                    "Authorization".to_owned(),
                    "bearer top-secret-jwt".to_owned(),
                ),
                ("apns-topic".to_owned(), "com.example.app".to_owned()),
            ],
            body: Some(r#"{"assertion":"secret-assertion"}"#.to_owned()),
        };
        let dbg = format!("{req:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("top-secret-jwt"));
        assert!(!dbg.contains("secret-assertion"));
        assert_eq!(req.header("authorization"), Some("bearer top-secret-jwt"));
    }

    #[test]
    fn mock_transport_replays_fifo_and_exhausts() {
        let mock = MockTransport::new();
        mock.enqueue(HttpResponse::new(200, "{}"));
        mock.enqueue_error(TransportError::Timeout);

        let req = || HttpRequest {
            method: HttpMethod::Post,
            url: "https://example.test".to_owned(),
            headers: Vec::new(),
            body: None,
        };
        assert_eq!(block_on(mock.send(req())).unwrap().status, 200);
        assert_eq!(block_on(mock.send(req())), Err(TransportError::Timeout));
        assert_eq!(block_on(mock.send(req())), Err(TransportError::Exhausted));
        assert_eq!(mock.requests().len(), 3);
    }
}
