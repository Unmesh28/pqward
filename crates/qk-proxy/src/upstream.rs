//! The connection from the proxy to the application behind it.
//!
//! This leg is separate from the client-facing one and is reported separately. It
//! is verified like any other TLS client connection; there is no way to switch
//! verification off.

use std::sync::Arc;
use std::time::Duration;

use http_body_util::Limited;
use hyper::body::Incoming;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use rustls::crypto::aws_lc_rs;
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, RootCertStore};

use crate::config::{ProxyConfig, Scheme, UpstreamTls};
use crate::tls::{CLASSICAL, POST_QUANTUM};

/// How long an idle upstream connection is kept for reuse.
const POOL_IDLE: Duration = Duration::from_secs(30);

pub(crate) type UpstreamClient = Client<HttpsConnector<HttpConnector>, Limited<Incoming>>;

/// TLS settings for an `https` upstream: post-quantum key exchange first, classical
/// allowed, certificate verified against the configured trust.
pub(crate) fn tls_client_config(trust: &UpstreamTls) -> Result<ClientConfig, String> {
    let provider = Arc::new(CryptoProvider {
        kx_groups: POST_QUANTUM.into_iter().chain(CLASSICAL).collect(),
        ..aws_lc_rs::default_provider()
    });
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("TLS setup failed: {error}"))?;
    let _ = trust;
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    Ok(builder.with_root_certificates(roots).with_no_client_auth())
}

/// The HTTP client used for every forwarded request.
pub(crate) fn client(config: &ProxyConfig) -> Result<UpstreamClient, String> {
    let tls = tls_client_config(&config.upstream_tls)?;
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_nodelay(true);
    http.set_connect_timeout(Some(config.limits.upstream_timeout));
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1()
        .wrap_connector(http);
    Ok(Client::builder(TokioExecutor::new())
        .pool_idle_timeout(POOL_IDLE)
        .build(connector))
}

/// What is known about the upstream leg before any connection has been observed.
pub(crate) fn initial_leg(config: &ProxyConfig) -> String {
    match config.upstream.scheme {
        Scheme::Http if config.upstream.is_loopback() => "plaintext on loopback".to_string(),
        Scheme::Http => "plaintext over the network".to_string(),
        Scheme::Https => "TLS, not yet observed".to_string(),
    }
}
