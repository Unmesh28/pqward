//! Entry point for the `forward_path` fuzz target. Not part of the public interface.
//!
//! Arbitrary bytes are parsed as HTTP/1.1 by the same server code the proxy uses,
//! each resulting request head goes through the real rewriting step, and the
//! result is checked against the properties the upstream relies on.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::OnceLock;

use bytes::Bytes;
use http::header::{COOKIE, HOST};
use http::request::Parts;
use http::{Request, Response};
use http_body_util::Empty;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;

use crate::config::{Mode, Scheme, Upstream};
use crate::forward::prepare;

const UPSTREAM_HOST: &str = "127.0.0.1";
const UPSTREAM_PORT: u16 = 3000;
const CLIENT_IP: &str = "192.0.2.1";

/// Feed `bytes` to the proxy's request handling as if a client had sent them.
/// Panics if a forwarded request head breaks one of the properties below.
pub fn request(bytes: &[u8]) {
    static RUNTIME: OnceLock<Option<Runtime>> = OnceLock::new();
    let runtime = RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()
    });
    let Some(runtime) = runtime else {
        return;
    };
    runtime.block_on(async {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let service = service_fn(|request: Request<Incoming>| {
            let upstream = Upstream {
                scheme: Scheme::Http,
                host: UPSTREAM_HOST.to_string(),
                port: UPSTREAM_PORT,
            };
            let peer = SocketAddr::from(([192, 0, 2, 1], 5555));
            let (mut parts, _body) = request.into_parts();
            if prepare(&upstream, Mode::Inbound, &mut parts, peer).is_ok() {
                check(&parts);
            }
            async { Ok::<_, Infallible>(Response::new(Empty::<Bytes>::new())) }
        });
        let connection = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(server), service);
        let feed = async {
            let _ = client.write_all(bytes).await;
            let _ = client.shutdown().await;
            let mut replies = Vec::new();
            let _ = client.read_to_end(&mut replies).await;
        };
        let _ = tokio::join!(connection, feed);
    });
}

/// What must hold for every request head the proxy is willing to forward.
fn check(parts: &Parts) {
    // It goes to the configured upstream and nowhere else.
    assert_eq!(parts.uri.scheme_str(), Some("http"));
    assert_eq!(parts.uri.host(), Some(UPSTREAM_HOST));
    assert_eq!(parts.uri.port_u16(), Some(UPSTREAM_PORT));
    assert!(parts.uri.path().starts_with('/'));

    // The upstream cannot be confused about which host or which cookies.
    assert!(parts.headers.get_all(HOST).iter().count() <= 1);
    assert!(parts.headers.get_all(COOKIE).iter().count() <= 1);

    // Nothing that describes the client's connection, or claims an identity.
    for name in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        assert!(!parts.headers.contains_key(name), "{name} was forwarded");
    }
    let only = |name: &str, expected: &str| {
        let mut values = parts.headers.get_all(name).iter();
        assert_eq!(values.next().and_then(|v| v.to_str().ok()), Some(expected));
        assert!(values.next().is_none(), "more than one {name}");
    };
    only("x-forwarded-for", CLIENT_IP);
    only("x-real-ip", CLIENT_IP);
    only("x-forwarded-proto", "https");
    assert_eq!(parts.headers.get_all("forwarded").iter().count(), 1);
    for name in parts.headers.keys() {
        let name = name.as_str();
        let ours = matches!(
            name,
            "x-forwarded-for" | "x-forwarded-proto" | "x-forwarded-host"
        );
        assert!(
            !name.starts_with("x-forwarded-") || ours,
            "{name} was forwarded"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::request;

    #[test]
    fn ordinary_and_hostile_requests_keep_the_properties() {
        for bytes in [
            &b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n"[..],
            b"POST * HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi",
            b"GET /x HTTP/1.1\r\nHost: a\r\nHost: b\r\nConnection: x-forwarded-for\r\nX-Forwarded-For: 6.6.6.6\r\nX-Forwarded-Evil: 1\r\n\r\n",
            b"GET //evil.example/ HTTP/1.1\r\nHost: a\r\nCookie: a=1\r\nCookie: b=2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"\x16\x03\x01not http at all",
            b"",
        ] {
            request(bytes);
        }
    }
}
