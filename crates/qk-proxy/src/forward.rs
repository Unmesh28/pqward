//! Forwards one HTTP request to the upstream and relays the answer.

use std::error::Error as StdError;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue, CONNECTION, CONTENT_LENGTH, HOST};
use http::{HeaderMap, Request, Response, StatusCode, Uri, Version};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Incoming;

use crate::config::{Limits, Scheme, Upstream};
use crate::metrics::Metrics;
use crate::upstream::UpstreamClient;

pub(crate) type BoxError = Box<dyn StdError + Send + Sync>;
pub(crate) type ProxyBody = BoxBody<Bytes, BoxError>;

/// Headers that describe one connection and must not travel to the next (RFC 9110, 7.6.1).
const HOP_BY_HOP: [&str; 9] = [
    "connection",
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
    pub(crate) client: UpstreamClient,
    pub(crate) upstream: Upstream,
    pub(crate) limits: Limits,
    pub(crate) metrics: Arc<Metrics>,
}

impl Forwarder {
    /// Forward a request. Never fails: every problem becomes an HTTP error response.
    pub(crate) async fn forward(
        &self,
        request: Request<Incoming>,
        client: SocketAddr,
    ) -> Response<ProxyBody> {
        self.metrics.request();

        let declared_length = request
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok());
        if declared_length.is_some_and(|length| length > self.limits.max_body_bytes) {
            return error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the request body is larger than this proxy accepts",
            );
        }

        let (mut parts, body) = request.into_parts();
        let original_host = parts
            .headers
            .get(HOST)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
            .or_else(|| parts.uri.authority().map(|a| a.as_str().to_string()));

        let path = parts.uri.path_and_query().map_or("/", |path| path.as_str());
        let scheme = match self.upstream.scheme {
            Scheme::Http => "http",
            Scheme::Https => "https",
        };
        let target = format!("{scheme}://{}{path}", self.upstream.authority());
        let Ok(uri) = target.parse::<Uri>() else {
            return error(
                StatusCode::BAD_REQUEST,
                "the request path could not be forwarded",
            );
        };

        strip_hop_by_hop(&mut parts.headers);
        set_forwarding_headers(&mut parts.headers, client, original_host.as_deref());
        parts.uri = uri;
        parts.version = Version::HTTP_11;

        let limit = usize::try_from(self.limits.max_body_bytes).unwrap_or(usize::MAX);
        let outgoing = Request::from_parts(parts, Limited::new(body, limit));

        let answer =
            tokio::time::timeout(self.limits.upstream_timeout, self.client.request(outgoing)).await;
        match answer {
            Err(_) => {
                self.metrics.upstream_error("timeout");
                error(
                    StatusCode::GATEWAY_TIMEOUT,
                    "the application behind this proxy did not answer in time",
                )
            }
            Ok(Err(failure)) => {
                if caused_by::<LengthLimitError>(&failure) {
                    return error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "the request body is larger than this proxy accepts",
                    );
                }
                let kind = if caused_by::<rustls::Error>(&failure) {
                    "tls"
                } else if failure.is_connect() {
                    "connect"
                } else {
                    "other"
                };
                self.metrics.upstream_error(kind);
                tracing::warn!(event = "upstream_error", kind, "upstream request failed");
                error(
                    StatusCode::BAD_GATEWAY,
                    "the application behind this proxy did not answer",
                )
            }
            Ok(Ok(response)) => {
                let (mut parts, body) = response.into_parts();
                strip_hop_by_hop(&mut parts.headers);
                let body = body.map_err(|error| Box::new(error) as BoxError).boxed();
                Response::from_parts(parts, body)
            }
        }
    }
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

/// Tell the upstream who the client was and how it connected.
fn set_forwarding_headers(headers: &mut HeaderMap, client: SocketAddr, host: Option<&str>) {
    let ip = client.ip().to_string();

    let chain = match headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
    {
        Some(existing) if !existing.trim().is_empty() => format!("{existing}, {ip}"),
        _ => ip.clone(),
    };
    set(headers, "x-forwarded-for", &chain);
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
    let combined = match headers
        .get("forwarded")
        .and_then(|value| value.to_str().ok())
    {
        Some(existing) if !existing.trim().is_empty() => format!("{existing}, {forwarded}"),
        _ => forwarded,
    };
    set(headers, "forwarded", &combined);
}

fn set(headers: &mut HeaderMap, name: &'static str, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        headers.insert(HeaderName::from_static(name), value);
    }
}

/// True when `failure` or anything in its source chain is a `T`.
///
/// An `io::Error` that wraps another error does not expose it through `source()`,
/// so that wrapper is looked into explicitly. TLS failures arrive that way.
fn caused_by<T: StdError + 'static>(failure: &(dyn StdError + 'static)) -> bool {
    let mut current = Some(failure);
    while let Some(error) = current {
        if error.is::<T>() {
            return true;
        }
        let wrapped = error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref);
        if let Some(inner) = wrapped {
            if caused_by::<T>(inner) {
                return true;
            }
        }
        current = error.source();
    }
    false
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
