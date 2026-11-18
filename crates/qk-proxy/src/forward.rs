//! Forwards one HTTP request to the upstream and relays the answer.

use std::error::Error as StdError;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue, CONNECTION, CONTENT_LENGTH, COOKIE, HOST, UPGRADE};
use http::request::Parts;
use http::{HeaderMap, Request, Response, StatusCode, Uri, Version};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use tokio::sync::{watch, Semaphore};
use tokio::time::Instant;

use crate::body::{Holding, Tracked};
use crate::config::{Limits, Mode, Scheme, Upstream};
use crate::lifetime::ConnectionEnd;
use crate::metrics::Metrics;
use crate::tunnel;
use crate::upstream::{refused_as_client, UpstreamClient};

pub(crate) type BoxError = Box<dyn StdError + Send + Sync>;
pub(crate) type ProxyBody = BoxBody<Bytes, BoxError>;

/// Headers that describe one connection and must not travel to the next (RFC 9110, 7.6.1).
const HOP_BY_HOP: [&str; 10] = [
    "connection",
    // Belongs to an HTTP/1.1 upgrade to cleartext HTTP/2, which is never forwarded.
    "http2-settings",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub(crate) struct Forwarder {
    /// Replaced as a whole at a reload, so a renewed client certificate is used
    /// by every request that starts after it.
    pub(crate) client: RwLock<UpstreamClient>,
    /// The description of the upstream leg, shared with the listener.
    pub(crate) leg: Arc<RwLock<String>>,
    pub(crate) upstream: Upstream,
    pub(crate) mode: Mode,
    /// Outbound `require`: the upstream leg offers post-quantum key exchange only.
    pub(crate) upstream_must_be_post_quantum: bool,
    pub(crate) limits: Limits,
    pub(crate) metrics: Arc<Metrics>,
    /// One permit per request being forwarded, across all client connections.
    pub(crate) in_flight: Arc<Semaphore>,
}

impl Forwarder {
    /// Forward a request. Never fails: every problem becomes an HTTP error response.
    ///
    /// `connection` is what keeps the client's connection slot. A tunnel takes a
    /// share of it, so the slot stays taken for as long as the tunnel is open.
    /// `end` becomes true when the client's connection must end: the proxy is
    /// stopping, or what authenticated the client no longer holds. An open tunnel
    /// closes then.
    pub(crate) async fn forward<C: Send + Sync + 'static>(
        &self,
        mut request: Request<Incoming>,
        client: SocketAddr,
        connection: Arc<C>,
        end: ConnectionEnd,
    ) -> Response<ProxyBody> {
        self.metrics.request();

        // One client connection can carry many requests at once over HTTP/2. This
        // bounds how many reach the application, whatever the connection count.
        let Ok(permit) = self.in_flight.clone().try_acquire_owned() else {
            self.metrics.request_shed();
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "this proxy is forwarding as many requests as it is set to allow; try again",
            );
        };

        let declared_length = request
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok());
        if declared_length.is_some_and(|length| length > self.limits.max_body_bytes) {
            return too_large();
        }

        // A request to open a WebSocket. That is the only protocol switch carried:
        // anything else (cleartext HTTP/2, say) would hand the client a channel to
        // the application that bypasses everything this proxy checks and rewrites.
        let protocol = request
            .headers()
            .get(UPGRADE)
            .filter(|protocol| {
                request.version() == Version::HTTP_11
                    && names_token(request.headers(), CONNECTION, "upgrade")
                    && protocol.as_bytes().eq_ignore_ascii_case(b"websocket")
            })
            .cloned();
        let client_upgrade = protocol.is_some().then(|| hyper::upgrade::on(&mut request));

        let (mut parts, body) = request.into_parts();
        if let Err(refusal) = prepare(&self.upstream, self.mode, &mut parts, client) {
            return error(refusal.status, refusal.reason);
        }
        if let Some(protocol) = &protocol {
            // These two are hop-by-hop and were removed; an upgrade is the one
            // case where they are meant for the next hop too.
            parts
                .headers
                .insert(CONNECTION, HeaderValue::from_static("upgrade"));
            parts.headers.insert(UPGRADE, protocol.clone());
        }

        let limit = usize::try_from(self.limits.max_body_bytes).unwrap_or(usize::MAX);
        let (body, mut body_sent) = Tracked::new(Limited::new(body, limit));
        let upstream_client = self
            .client
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let response = upstream_client.request(Request::from_parts(parts, body));
        tokio::pin!(response);

        // The upstream's time to answer starts once the whole request has been
        // sent, so a slow upload that is still moving is not cut off. A stalled
        // upload is ended by the connection's own no-progress limit.
        let mut deadline = None;
        let answer = loop {
            tokio::select! {
                result = &mut response => break Some(result),
                () = sent(&mut body_sent), if deadline.is_none() => {
                    deadline = Some(Instant::now() + self.limits.upstream_timeout);
                }
                () = until(deadline) => break None,
            }
        };

        match answer {
            None => {
                self.metrics.upstream_error("timeout");
                error(
                    StatusCode::GATEWAY_TIMEOUT,
                    "the application behind this proxy did not answer in time",
                )
            }
            Some(Err(failure)) => {
                if caused_by::<LengthLimitError>(&failure) {
                    return too_large();
                }
                let kind = if cause::<rustls::Error>(&failure).is_some_and(refused_as_client) {
                    "client_cert"
                } else if caused_by::<rustls::Error>(&failure) {
                    "tls"
                } else if failure.is_connect() {
                    "connect"
                } else {
                    "other"
                };
                self.metrics.upstream_error(kind);
                tracing::warn!(event = "upstream_error", kind, "upstream request failed");
                if kind == "client_cert" {
                    // This request's own handshake finished on the proxy's side
                    // before the upstream refused it, and was described as it
                    // looked then. Say what is now known.
                    *self
                        .leg
                        .write()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                        crate::upstream::REFUSED_AS_CLIENT.to_string();
                }
                // In outbound mode the reader of this message is the operator's
                // own application. In inbound mode it is whoever connected, who
                // is told nothing about how the inside is set up: the reason is
                // in the log and the metrics.
                let message = match (self.mode, kind) {
                    (Mode::Outbound, "client_cert") => {
                        "the remote service asks for a client certificate, and this proxy has none configured or the one it presented was not accepted"
                    }
                    (Mode::Outbound, "tls") if self.upstream_must_be_post_quantum => {
                        "the remote service could not be reached over TLS with post-quantum key exchange, which this proxy is set to require; it may not offer it, or its certificate may not be trusted"
                    }
                    (Mode::Outbound, "tls") => {
                        "the remote service's TLS connection or certificate was not accepted"
                    }
                    (Mode::Outbound, _) => "the remote service did not answer",
                    (Mode::Inbound, _) => "the application behind this proxy did not answer",
                };
                error(StatusCode::BAD_GATEWAY, message)
            }
            Some(Ok(mut response)) => {
                if let (Some(client_upgrade), StatusCode::SWITCHING_PROTOCOLS) =
                    (client_upgrade, response.status())
                {
                    let upstream_upgrade = hyper::upgrade::on(&mut response);
                    let (mut parts, _) = response.into_parts();
                    let accepted = parts.headers.get(UPGRADE).cloned();
                    strip_hop_by_hop(&mut parts.headers);
                    parts
                        .headers
                        .insert(CONNECTION, HeaderValue::from_static("upgrade"));
                    if let Some(accepted) = accepted {
                        parts.headers.insert(UPGRADE, accepted);
                    }
                    tokio::spawn(tunnel::run(
                        client_upgrade,
                        upstream_upgrade,
                        self.limits.tunnel_idle_timeout,
                        end,
                        self.metrics.clone(),
                        (connection, permit),
                    ));
                    let empty = Empty::new().map_err(|never| match never {}).boxed();
                    return Response::from_parts(parts, empty);
                }
                let (mut parts, body) = response.into_parts();
                strip_hop_by_hop(&mut parts.headers);
                let body = body.map_err(|error| Box::new(error) as BoxError).boxed();
                // The request stays "in flight" until its response body is done.
                Response::from_parts(parts, Holding::new(body, permit).boxed())
            }
        }
    }
}

/// Resolves when the request body has been sent in full, or abandoned.
async fn sent(body_sent: &mut watch::Receiver<bool>) {
    let _ = body_sent.wait_for(|sent| *sent).await;
}

/// Resolves at `deadline`; never, if there is none yet.
async fn until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// Why a request is not forwarded.
#[derive(Debug)]
pub(crate) struct Refusal {
    pub(crate) status: StatusCode,
    pub(crate) reason: &'static str,
}

const NOT_FORWARDABLE: Refusal = Refusal {
    status: StatusCode::BAD_REQUEST,
    reason: "this request cannot be forwarded as it is written",
};

const OTHER_HOST: Refusal = Refusal {
    status: StatusCode::MISDIRECTED_REQUEST,
    reason: "this proxy forwards to one service only, and the request named another host. It is not a general HTTP proxy: point the application at its address directly instead of setting it as HTTP_PROXY",
};

/// True when an absolute-form request target names the upstream itself.
fn names_upstream(uri: &Uri, upstream: &Upstream) -> bool {
    let host = uri.host().unwrap_or_default();
    let host = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    host.eq_ignore_ascii_case(&upstream.host)
        && uri.port_u16().is_none_or(|port| port == upstream.port)
}

/// Rewrite a request head for the upstream, or say why it must be refused.
///
/// Everything a client can use to make the upstream believe something false is
/// decided here: where the request goes, which host it is for, and who sent it.
pub(crate) fn prepare(
    upstream: &Upstream,
    mode: Mode,
    parts: &mut Parts,
    client: SocketAddr,
) -> Result<(), Refusal> {
    // An application that treats an outbound proxy as a general one sends it
    // requests for any host, credentials included. Those must not be delivered
    // to the one configured service as if they were meant for it.
    let absolute = parts.version < Version::HTTP_2 && parts.uri.scheme().is_some();
    if mode == Mode::Outbound && absolute && !names_upstream(&parts.uri, upstream) {
        return Err(OTHER_HOST);
    }

    // Only origin-form targets (`/path?query`) are forwarded. `*`, `host:port` and
    // anything else would otherwise be glued onto the upstream address.
    let path = parts
        .uri
        .path_and_query()
        .map(|path| path.as_str())
        .filter(|path| path.starts_with('/'))
        .ok_or(NOT_FORWARDABLE)?
        .to_string();

    let scheme = match upstream.scheme {
        Scheme::Http => "http",
        Scheme::Https => "https",
    };
    let uri = Uri::builder()
        .scheme(scheme)
        .authority(upstream.authority())
        .path_and_query(path)
        .build()
        .map_err(|_| NOT_FORWARDABLE)?;

    match mode {
        Mode::Inbound => {
            // Exactly one host, in plain visible ASCII, or none at all.
            let mut hosts = parts.headers.get_all(HOST).iter();
            let host = match (hosts.next(), hosts.next()) {
                (Some(_), Some(_)) => return Err(NOT_FORWARDABLE),
                (Some(value), None) => {
                    let host = value.to_str().map_err(|_| NOT_FORWARDABLE)?;
                    if host.is_empty() || !host.bytes().all(|b| b.is_ascii_graphic()) {
                        return Err(NOT_FORWARDABLE);
                    }
                    Some(host.to_string())
                }
                (None, _) => parts.uri.authority().map(|a| a.as_str().to_string()),
            };
            strip_hop_by_hop(&mut parts.headers);
            strip_client_identity(&mut parts.headers);
            join_cookies(&mut parts.headers);
            set_forwarding_headers(&mut parts.headers, client, host.as_deref());
        }
        Mode::Outbound => {
            // The application on this machine is the client of the remote service
            // and is trusted: its headers pass. The host it used to reach this
            // proxy is replaced by the remote service's own, and nothing is added
            // that would tell the remote service about the local side.
            strip_hop_by_hop(&mut parts.headers);
            join_cookies(&mut parts.headers);
            set(&mut parts.headers, "host", &upstream.host_header());
        }
    }
    parts.uri = uri;
    parts.version = Version::HTTP_11;
    Ok(())
}

/// True when the comma-separated header `name` lists `token`, in any letter case.
fn names_token(headers: &HeaderMap, name: HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|listed| listed.trim().eq_ignore_ascii_case(token))
}

/// Remove the fixed hop-by-hop headers and any header named in `Connection`.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|token| HeaderName::from_bytes(token.trim().as_bytes()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
}

/// Drop what the client says about who it is and how it connected. This proxy is
/// the first hop that can know, so only its own statement reaches the upstream.
fn strip_client_identity(headers: &mut HeaderMap) {
    let claimed: Vec<HeaderName> = headers
        .keys()
        .filter(|name| {
            let name = name.as_str();
            name.starts_with("x-forwarded-") || name == "forwarded" || name == "x-real-ip"
        })
        .cloned()
        .collect();
    for name in claimed {
        headers.remove(name);
    }
}

/// HTTP/2 lets a client split its cookies across several fields. HTTP/1.1 expects
/// one `Cookie` header, so they are joined as RFC 9113 section 8.2.3 requires.
fn join_cookies(headers: &mut HeaderMap) {
    let cookies: Vec<&[u8]> = headers
        .get_all(COOKIE)
        .iter()
        .map(HeaderValue::as_bytes)
        .collect();
    if cookies.len() < 2 {
        return;
    }
    if let Ok(joined) = HeaderValue::from_bytes(&cookies.join(&b"; "[..])) {
        headers.insert(COOKIE, joined);
    }
}

/// Tell the upstream who the client was and how it connected.
fn set_forwarding_headers(headers: &mut HeaderMap, client: SocketAddr, host: Option<&str>) {
    let ip = client.ip().to_string();
    set(headers, "x-forwarded-for", &ip);
    set(headers, "x-real-ip", &ip);
    set(headers, "x-forwarded-proto", "https");

    // RFC 7239: an IPv6 address is bracketed and quoted.
    let forwarded_for = if client.is_ipv6() {
        format!("\"[{ip}]\"")
    } else {
        ip
    };
    let mut forwarded = format!("for={forwarded_for};proto=https");
    if let Some(host) = host {
        set(headers, "x-forwarded-host", host);
        set(headers, "host", host);
        // Only a plain host[:port] goes into the Forwarded header unquoted.
        let plain = host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'_'));
        if plain {
            forwarded.push_str(&format!(";host={host}"));
        }
    }
    set(headers, "forwarded", &forwarded);
}

fn set(headers: &mut HeaderMap, name: &'static str, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        headers.insert(HeaderName::from_static(name), value);
    }
}

/// True when `failure` or anything in its source chain is a `T`.
fn caused_by<T: StdError + 'static>(failure: &(dyn StdError + 'static)) -> bool {
    cause::<T>(failure).is_some()
}

/// The first `T` in `failure` or its source chain.
///
/// An `io::Error` that wraps another error does not expose it through `source()`,
/// so that wrapper is looked into explicitly. TLS failures arrive that way.
fn cause<'a, T: StdError + 'static>(failure: &'a (dyn StdError + 'static)) -> Option<&'a T> {
    let mut current = Some(failure);
    while let Some(error) = current {
        if let Some(found) = error.downcast_ref::<T>() {
            return Some(found);
        }
        let wrapped = error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref);
        if let Some(inner) = wrapped {
            let inner: &(dyn StdError + 'static) = inner;
            if let Some(found) = cause::<T>(inner) {
                return Some(found);
            }
        }
        current = error.source();
    }
    None
}

fn too_large() -> Response<ProxyBody> {
    error(
        StatusCode::PAYLOAD_TOO_LARGE,
        "the request body is larger than this proxy accepts",
    )
}

/// A plain-text error response from the proxy itself.
pub(crate) fn error(status: StatusCode, message: &str) -> Response<ProxyBody> {
    let text = format!("{} {message}\n", status.as_u16());
    let body = Full::new(Bytes::from(text))
        .map_err(|never| match never {})
        .boxed();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

#[cfg(test)]
mod tests {
    use http::Request;

    use super::*;

    fn upstream() -> Upstream {
        Upstream::parse("http://127.0.0.1:3000").unwrap()
    }

    fn prepared(target: &str, headers: &[(&str, &str)]) -> Result<Parts, StatusCode> {
        prepared_in(Mode::Inbound, target, headers)
    }

    fn prepared_in(
        mode: Mode,
        target: &str,
        headers: &[(&str, &str)],
    ) -> Result<Parts, StatusCode> {
        let mut request = Request::builder().uri(target);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let (mut parts, ()) = request.body(()).unwrap().into_parts();
        prepare(
            &upstream(),
            mode,
            &mut parts,
            "192.0.2.1:5555".parse().unwrap(),
        )
        .map_err(|refusal| refusal.status)?;
        Ok(parts)
    }

    #[test]
    fn the_upstream_address_cannot_be_changed_by_the_request_target() {
        for target in [
            "/",
            "/a?b=1",
            "//evil.example/x",
            "/@evil.example:9/x",
            "/%2e%2e/x",
        ] {
            let parts = prepared(target, &[("host", "shop.example")]).unwrap();
            assert_eq!(parts.uri.scheme_str(), Some("http"), "{target}");
            assert_eq!(parts.uri.host(), Some("127.0.0.1"), "{target}");
            assert_eq!(parts.uri.port_u16(), Some(3000), "{target}");
            assert_eq!(parts.uri.path_and_query().unwrap().as_str(), target);
        }
    }

    #[test]
    fn targets_that_are_not_paths_are_refused() {
        for target in ["*", "example.com:443", "http://other.example/x"] {
            let result = prepared(target, &[("host", "shop.example")]);
            match result {
                Err(status) => assert_eq!(status, StatusCode::BAD_REQUEST, "{target}"),
                // An absolute-form target is reduced to its path; the host it named is ignored.
                Ok(parts) => assert_eq!(parts.uri.port_u16(), Some(3000), "{target}"),
            }
        }
        assert_eq!(prepared("*", &[]).unwrap_err(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn only_this_proxys_statement_about_the_client_survives() {
        let parts = prepared(
            "/",
            &[
                ("host", "shop.example"),
                ("x-forwarded-for", "6.6.6.6"),
                ("x-forwarded-port", "80"),
                ("x-forwarded-ssl", "off"),
                ("x-real-ip", "6.6.6.6"),
                ("forwarded", "for=6.6.6.6"),
            ],
        )
        .unwrap();
        let get = |name: &str| {
            parts
                .headers
                .get(name)
                .map(|v| v.to_str().unwrap().to_string())
        };
        assert_eq!(get("x-forwarded-for").as_deref(), Some("192.0.2.1"));
        assert_eq!(get("x-real-ip").as_deref(), Some("192.0.2.1"));
        assert_eq!(get("x-forwarded-proto").as_deref(), Some("https"));
        assert_eq!(
            get("forwarded").as_deref(),
            Some("for=192.0.2.1;proto=https;host=shop.example")
        );
        assert_eq!(get("x-forwarded-port"), None);
        assert_eq!(get("x-forwarded-ssl"), None);
    }

    #[test]
    fn outbound_refuses_an_absolute_target_for_another_host() {
        for target in [
            "http://other.example/x",
            "https://other.example/x",
            "http://127.0.0.1:9999/x",
            "http://127.0.0.2:3000/x",
        ] {
            assert_eq!(
                prepared_in(Mode::Outbound, target, &[]).unwrap_err(),
                StatusCode::MISDIRECTED_REQUEST,
                "{target}"
            );
        }
        for target in [
            "/x",
            "http://127.0.0.1:3000/x",
            "http://127.0.0.1/x",
            "HTTP://127.0.0.1:3000/x",
        ] {
            let parts = prepared_in(Mode::Outbound, target, &[("host", "anything")]).unwrap();
            assert_eq!(parts.uri.host(), Some("127.0.0.1"), "{target}");
            assert_eq!(parts.uri.port_u16(), Some(3000), "{target}");
            assert_eq!(parts.headers["host"], "127.0.0.1:3000");
        }
    }
}
