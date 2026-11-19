//! The admin listener: health and metrics, nothing else. It carries no secrets and
//! takes no input beyond the request line, and binds to loopback unless told otherwise.

use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::metrics::Metrics;

/// How long an admin client may take to send its request head.
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
/// Hyper's smallest allowed read buffer; an admin request never needs more.
const MAX_HEAD_BYTES: usize = 8 * 1024;

/// Serve `/healthz` and `/metrics` until `shutdown` becomes true.
///
/// `/healthz` answers 200 only while `accepting` is true, so a proxy whose client
/// listener has stopped is never reported healthy.
pub async fn serve_admin(
    listener: TcpListener,
    metrics: Arc<Metrics>,
    accepting: Arc<AtomicBool>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        let stream = tokio::select! {
            _ = shutdown.wait_for(|stop| *stop) => return,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(_) => continue,
            },
        };
        let metrics = metrics.clone();
        let accepting = accepting.clone();
        tokio::spawn(async move {
            let service = service_fn(move |request| {
                let metrics = metrics.clone();
                let accepting = accepting.load(Ordering::Relaxed);
                async move { Ok::<_, Infallible>(respond(&request, &metrics, accepting)) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .max_buf_size(MAX_HEAD_BYTES)
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

fn respond(
    request: &Request<Incoming>,
    metrics: &Metrics,
    accepting: bool,
) -> Response<Full<Bytes>> {
    let (status, body) = if request.method() != Method::GET {
        (
            StatusCode::METHOD_NOT_ALLOWED,
            "method not allowed\n".to_string(),
        )
    } else {
        match request.uri().path() {
            "/healthz" if accepting => (StatusCode::OK, "ok\n".to_string()),
            "/healthz" => (
                StatusCode::SERVICE_UNAVAILABLE,
                "not accepting client connections\n".to_string(),
            ),
            "/metrics" => (StatusCode::OK, metrics.render()),
            _ => (StatusCode::NOT_FOUND, "not found\n".to_string()),
        }
    };
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    response
}
