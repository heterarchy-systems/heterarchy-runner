//! Bounded HTTP/1.1 JSON POST client restricted to loopback targets.

use std::net::SocketAddr;
use std::time::Duration;

use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Bytes;
use hyper::header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;

/// Stops the Hyper connection task when the request ends, fails, or is dropped.
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Bounded HTTP/1.1 JSON POST response returned by [`send_http_json_post`].
pub(crate) struct HttpJsonResponse {
    pub status: StatusCode,
    pub content_type: Option<String>,
    pub body: Bytes,
}

/// POST one JSON body to a loopback address within `timeout`.
pub(crate) async fn send_http_json_post(
    addr: SocketAddr,
    host_header: &str,
    path_and_query: &str,
    extra_headers: &[(&str, &str)],
    body: Vec<u8>,
    timeout: Duration,
    max_response_bytes: usize,
) -> Result<HttpJsonResponse, String> {
    if !addr.ip().to_canonical().is_loopback() || addr.port() == 0 {
        return Err("target HTTP address must be non-zero loopback".to_owned());
    }
    let len = body.len();
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(path_and_query)
        .header(HOST, host_header)
        .header(CONNECTION, "close")
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_LENGTH, len);
    for &(name, value) in extra_headers {
        builder = builder.header(name, value);
    }
    let req = builder
        .body(Full::new(Bytes::from(body)))
        .map_err(|err| err.to_string())?;

    tokio::time::timeout(timeout, async move {
        let stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|err| err.to_string())?;
        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .handshake::<_, Full<Bytes>>(TokioIo::new(stream))
            .await
            .map_err(|err| err.to_string())?;
        let _conn_guard = AbortOnDrop(tokio::spawn(conn));
        let resp = sender
            .send_request(req)
            .await
            .map_err(|err| err.to_string())?;
        let status = resp.status();
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|val| val.to_str().ok())
            .map(str::to_owned);
        let bytes = Limited::new(resp.into_body(), max_response_bytes)
            .collect()
            .await
            .map_err(|err| err.to_string())?
            .to_bytes();
        Ok(HttpJsonResponse {
            status,
            content_type,
            body: bytes,
        })
    })
    .await
    .map_err(|_| "HTTP POST timed out".to_owned())?
}
