//! One HTTP/1.1 exchange with the recovery service over its Unix socket.
use bytes::Bytes;
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use std::path::Path;
use std::time::Duration;
use tokio::net::UnixStream;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// The largest real answer is a page script of about 450 KB.
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CallError {
    /// Nothing was sent: the service is not running or not reachable.
    Unreachable,
    /// The request may have been processed.
    Interrupted,
}

pub async fn call(
    socket: &Path,
    method: Method,
    path: &str,
    body: Bytes,
    timeout: Duration,
) -> Result<Reply, CallError> {
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(socket))
        .await
        .map_err(|_| CallError::Unreachable)?
        .map_err(|_| CallError::Unreachable)?;
    tokio::time::timeout(timeout, exchange(stream, method, path, body))
        .await
        .map_err(|_| CallError::Interrupted)?
}

async fn exchange(
    stream: UnixStream,
    method: Method,
    path: &str,
    body: Bytes,
) -> Result<Reply, CallError> {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "recovery")
        .header("content-type", "application/json")
        .body(Full::new(body))
        .map_err(|_| CallError::Unreachable)?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| CallError::Unreachable)?;
    tokio::spawn(connection);
    let response = sender
        .send_request(request)
        .await
        .map_err(|_| CallError::Interrupted)?;
    let (parts, body) = response.into_parts();
    let body = Limited::new(body, MAX_RESPONSE_BYTES)
        .collect()
        .await
        .map_err(|_| CallError::Interrupted)?
        .to_bytes();
    Ok(Reply {
        status: parts.status,
        headers: parts.headers,
        body,
    })
}
