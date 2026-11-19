//! Wraps the upstream connector so that every TLS connection made to the upstream
//! is counted and logged with the key exchange it actually negotiated.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};

use http::Uri;
use hyper_rustls::{HttpsConnector, MaybeHttpsStream};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioIo;
use pqward_core::{Group, TlsVersion};
use rustls::ProtocolVersion;
use tokio::net::TcpStream;
use tower_service::Service;

use crate::config::Policy;
use crate::forward::BoxError;
use crate::metrics::Metrics;

type Stream = MaybeHttpsStream<TokioIo<TcpStream>>;

#[derive(Clone)]
pub(crate) struct Observing {
    pub(crate) inner: HttpsConnector<HttpConnector>,
    pub(crate) metrics: Arc<Metrics>,
    pub(crate) policy: Policy,
    /// `verified` or `pinned`.
    pub(crate) trust: &'static str,
    /// The description of the upstream leg, kept current by real connections.
    pub(crate) leg: Arc<RwLock<String>>,
}

impl Service<Uri> for Observing {
    type Response = Stream;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Stream, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let connecting = self.inner.call(uri);
        let metrics = self.metrics.clone();
        let policy = self.policy;
        let trust = self.trust;
        let leg = self.leg.clone();
        Box::pin(async move {
            let stream = connecting.await?;
            if let MaybeHttpsStream::Https(tls) = &stream {
                let (_, session) = tls.inner().get_ref();
                let version = match session.protocol_version() {
                    Some(ProtocolVersion::TLSv1_3) => TlsVersion::Tls13,
                    _ => TlsVersion::Tls12,
                };
                let group = session
                    .negotiated_key_exchange_group()
                    .map(|group| Group::from_iana(u16::from(group.name())));
                metrics.upstream_handshake(group.as_ref(), version);
                *leg.write().unwrap_or_else(|poisoned| poisoned.into_inner()) =
                    crate::upstream::describe(version, group.as_ref(), trust);
                tracing::info!(
                    event = "upstream_connection",
                    tls = %version,
                    group = group.as_ref().map_or("unknown", |group| group.name.as_str()),
                    post_quantum = group.as_ref().is_some_and(Group::is_post_quantum),
                    policy = %policy,
                    "connected to the upstream"
                );
            }
            Ok(stream)
        })
    }
}
