//! Minimal blocking HTTP/1.1 client for byte-exact capture.
//!
//! Design constraints, in order:
//!
//! 1. **Byte-exact bodies.** The client reads the response to the end and
//!    hands back the body verbatim. No decoding, no re-encoding.
//! 2. **No new dependencies.** `std::net::TcpStream` only; tokio stays out of
//!    the harness (capture is a batch tool, not a server).
//! 3. **Deterministic requests.** One short-lived connection per request with
//!    `Connection: close` — Node honors it and closes the socket, so
//!    read-to-EOF terminates the exchange without chunked-TE bookkeeping.
//!    Absent-Content-Length + close is valid HTTP/1.1 framing.
//! 4. **Loud failures.** Malformed responses, non-UTF-8 bodies and timeouts are
//!    typed [`HarnessError`] variants carrying the peer address.

use crate::error::{HarnessError, HarnessResult};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Default per-request timeout (connect + read).
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// An outgoing request frame, exact bytes except `Host`/`Connection` framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestFrame {
    /// `GET` | `POST`.
    pub method: String,
    /// Request target, `/path[?query]` — pre-encoded by the fixture.
    pub target: String,
    /// Request headers, in order (excluding `Host`, `Connection`).
    pub headers: Vec<(String, String)>,
    /// Optional body, sent with a `Content-Length` framing header.
    pub body: Option<String>,
}

impl RequestFrame {
    /// GET with the given pre-encoded target.
    pub fn get(target: impl Into<String>) -> Self {
        Self {
            method: "GET".to_owned(),
            target: target.into(),
            headers: Vec::new(),
            body: None,
        }
    }

    /// POST with a JSON body (adds `Content-Type: application/json`).
    pub fn post_json(target: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            method: "POST".to_owned(),
            target: target.into(),
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: Some(body.into()),
        }
    }

    /// Attach (or replace) an `Authorization: Bearer <token>` header.
    pub fn bearer(mut self, token: &str) -> Self {
        self.headers
            .retain(|(name, _)| !name.eq_ignore_ascii_case("authorization"));
        self.headers
            .push(("Authorization".to_owned(), format!("Bearer {token}")));
        self
    }
}

/// A parsed HTTP/1.1 response: status, headers in wire order, exact body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The status line's code.
    pub status: u16,
    /// Lowercased header names, values as received.
    pub headers: Vec<(String, String)>,
    /// Exact body bytes as UTF-8 (or [`HarnessError::NonUtf8Body`] before this
    /// struct is produced).
    pub body: String,
}

/// The `host:port` part of a base URL — the harness talks to
/// `http://127.0.0.1:<port>` only (loopback conformance targets).
pub fn host_port(base_url: &str) -> HarnessResult<SocketAddr> {
    let rest = base_url.strip_prefix("http://").ok_or_else(|| {
        HarnessError::Config(format!("base URL must be http:// scheme: {base_url}"))
    })?;
    let rest = rest
        .trim_end_matches('/')
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    rest.to_socket_addrs()
        .map_err(|source| HarnessError::Connect {
            addr: rest.to_owned(),
            source,
        })?
        .find(|addr| addr.is_ipv4())
        .ok_or_else(|| HarnessError::Config(format!("no IPv4 address for {base_url}")))
}

/// Health probe: does something answer `/server/ping` with `pong`?
/// Errors (connect refused, timeouts) count as "not up" — this is a preflight,
/// failures are surfaced by the caller that cares (loud boot below).
pub fn ping(addr: &str) -> HarnessResult<bool> {
    let response = match dispatch(addr, &RequestFrame::get("/server/ping"), 2) {
        Ok(response) => response,
        Err(_) => return Ok(false),
    };
    Ok(response.status == 200 && response.body.trim() == "pong")
}

/// Dispatch one frame; read the full response.
///
/// `addr` is a `host:port` socket address string. The frame always carries
/// `Host: <addr>` and `Connection: close`.
pub fn dispatch(addr: &str, frame: &RequestFrame, timeout_secs: u64) -> HarnessResult<Response> {
    let socket_addr = host_port(&format!("http://{addr}"))?;
    let stream = TcpStream::connect_timeout(&socket_addr, Duration::from_secs(timeout_secs))
        .map_err(|source| HarnessError::Connect {
            addr: addr.to_owned(),
            source,
        })?;
    stream
        .set_read_timeout(Some(Duration::from_secs(timeout_secs)))
        .map_err(|source| HarnessError::Io {
            addr: addr.to_owned(),
            source,
        })?;
    stream
        .set_write_timeout(Some(Duration::from_secs(timeout_secs)))
        .map_err(|source| HarnessError::Io {
            addr: addr.to_owned(),
            source,
        })?;

    let mut stream = stream;
    let request = render_frame(addr, frame);
    stream
        .write_all(&request)
        .map_err(|source| HarnessError::Io {
            addr: addr.to_owned(),
            source,
        })?;
    stream.flush().map_err(|source| HarnessError::Io {
        addr: addr.to_owned(),
        source,
    })?;

    let mut bytes = Vec::new();
    stream
        .read_to_end(&mut bytes)
        .map_err(|source| match source.kind() {
            std::io::ErrorKind::TimedOut => HarnessError::Timeout {
                addr: addr.to_owned(),
                secs: timeout_secs,
            },
            _ => HarnessError::Io {
                addr: addr.to_owned(),
                source,
            },
        })?;
    parse_response(addr, bytes)
}

/// Serialize the frame into HTTP/1.1 bytes.
fn render_frame(addr: &str, frame: &RequestFrame) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("{} {} HTTP/1.1\r\n", frame.method, frame.target).as_bytes());
    out.extend_from_slice(format!("Host: {addr}\r\n").as_bytes());
    for (name, value) in &frame.headers {
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    if let Some(body) = &frame.body {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    if let Some(body) = &frame.body {
        out.extend_from_slice(body.as_bytes());
    }
    out
}

/// Parse status line + headers + body from the full byte buffer.
fn parse_response(addr: &str, bytes: Vec<u8>) -> HarnessResult<Response> {
    let head_end = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| HarnessError::BadResponse {
            addr: addr.to_owned(),
            message: "no header terminator (CRLF CRLF) in response".to_owned(),
        })?;
    let head = std::str::from_utf8(&bytes[..head_end]).map_err(|_| HarnessError::BadResponse {
        addr: addr.to_owned(),
        message: "status line/headers are not UTF-8".to_owned(),
    })?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or_else(|| HarnessError::BadResponse {
        addr: addr.to_owned(),
        message: "empty response".to_owned(),
    })?;
    let mut status_parts = status_line.splitn(3, ' ');
    let version = status_parts
        .next()
        .ok_or_else(|| HarnessError::BadResponse {
            addr: addr.to_owned(),
            message: format!("unparseable status line: {status_line:?}"),
        })?;
    if !version.starts_with("HTTP/") {
        return Err(HarnessError::BadResponse {
            addr: addr.to_owned(),
            message: format!("unparseable status line: {status_line:?}"),
        });
    }
    let status: u16 = status_parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| HarnessError::BadResponse {
            addr: addr.to_owned(),
            message: format!("unparseable status code in {status_line:?}"),
        })?;

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(HarnessError::BadResponse {
                addr: addr.to_owned(),
                message: format!("unparseable header line: {line:?}"),
            });
        };
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }

    let body_start = head_end + 4;
    let body_bytes = &bytes[body_start..];
    let body = std::str::from_utf8(body_bytes).map_err(|_| HarnessError::NonUtf8Body {
        addr: addr.to_owned(),
        n: body_bytes.len(),
    })?;
    Ok(Response {
        status,
        headers,
        body: body.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_framed_request_bytes() {
        let frame = RequestFrame::post_json("/auth/login", r#"{"email":"a"}"#).bearer("tok");
        let bytes = String::from_utf8(render_frame("127.0.0.1:8060", &frame)).unwrap();
        let lines: Vec<&str> = bytes.split("\r\n").collect();
        assert_eq!(lines[0], "POST /auth/login HTTP/1.1");
        assert_eq!(lines[1], "Host: 127.0.0.1:8060");
        assert!(lines.contains(&"Content-Type: application/json"));
        assert!(lines.contains(&"Authorization: Bearer tok"));
        assert!(lines.contains(&"Content-Length: 13"));
        assert!(lines.contains(&"Connection: close"));
        assert!(bytes.ends_with(r#"{"email":"a"}"#));
    }

    #[test]
    fn parses_status_headers_and_exact_body() {
        let raw = b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json; charset=utf-8\r\nVary: Origin\r\n\r\n{\"errors\":[]}";
        let response =
            parse_response("peer", raw.to_vec()).expect("well-formed response must parse");
        assert_eq!(response.status, 403);
        assert_eq!(
            response.headers,
            vec![
                (
                    "content-type".to_owned(),
                    "application/json; charset=utf-8".to_owned()
                ),
                ("vary".to_owned(), "Origin".to_owned()),
            ]
        );
        assert_eq!(response.body, "{\"errors\":[]}");
    }

    #[test]
    fn rejects_garbage_loudly() {
        assert!(parse_response("peer", b"not http".to_vec()).is_err());
        assert!(parse_response("peer", b"HTTP/1.1 abc X\r\n\r\n".to_vec()).is_err());
        assert!(parse_response("peer", b"HTTP/1.1 200 OK\r\nX: y\r\n".to_vec()).is_err());
        let bad = b"HTTP/1.1 200 OK\r\n\r\n\x80\x81";
        match parse_response("peer", bad.to_vec()) {
            Err(HarnessError::NonUtf8Body { n: 2, .. }) => {}
            other => panic!("expected NonUtf8Body, got {other:?}"),
        }
    }

    #[test]
    fn host_port_rejects_non_http_schemes() {
        assert!(host_port("https://127.0.0.1:8060").is_err());
        assert!(host_port("http://127.0.0.1:8060").is_ok());
    }

    #[test]
    fn connecting_to_a_closed_port_is_a_typed_connect_error() {
        // Hold a port, learn its number, drop it — guaranteed closed socket.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let frame = RequestFrame::get("/server/ping");
        match dispatch(&format!("127.0.0.1:{port}"), &frame, 2) {
            Err(HarnessError::Connect { .. }) => {}
            other => panic!("expected Connect, got {other:?}"),
        }
    }
}
