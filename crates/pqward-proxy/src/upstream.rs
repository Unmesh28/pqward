//! The connection from the proxy to the application behind it.
//!
//! This leg is separate from the client-facing one and is reported separately. It
//! is verified like any other TLS client connection; there is no way to switch
//! verification off.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use http_body_util::Limited;
use hyper::body::Incoming;
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use pqward_core::{Group, TlsVersion};
use rustls::client::WantsClientCert;
use rustls::crypto::aws_lc_rs;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ConfigBuilder, ProtocolVersion, RootCertStore};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::body::Tracked;
use crate::config::{Mode, Policy, ProxyConfig, Scheme, UpstreamTls};
use crate::connector::Observing;
use crate::metrics::Metrics;
use crate::pin;
use crate::tls::{CLASSICAL, POST_QUANTUM};

/// How long an idle upstream connection is kept for reuse.
const POOL_IDLE: Duration = Duration::from_secs(30);

pub(crate) type UpstreamClient = Client<Observing, Tracked<Limited<Incoming>>>;

/// True when the policy governs the upstream leg and demands post-quantum key
/// exchange there: outbound mode with `require`.
pub(crate) fn upstream_must_be_post_quantum(config: &ProxyConfig) -> bool {
    config.mode == Mode::Outbound && config.policy == Policy::Require
}

/// TLS settings for an `https` upstream: post-quantum key exchange first, with the
/// certificate verified against the configured trust. Classical key exchange is
/// offered as well unless `post_quantum_only`, in which case nothing classical is
/// offered and TLS 1.3 is the only version, so no classical connection can be made.
pub(crate) fn tls_client_config(
    trust: &UpstreamTls,
    post_quantum_only: bool,
) -> Result<ClientConfig, String> {
    let kx_groups = if post_quantum_only {
        POST_QUANTUM.to_vec()
    } else {
        POST_QUANTUM.into_iter().chain(CLASSICAL).collect()
    };
    let versions: &[&'static rustls::SupportedProtocolVersion] = if post_quantum_only {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };
    let provider = Arc::new(CryptoProvider {
        kx_groups,
        ..aws_lc_rs::default_provider()
    });
    let algorithms = provider.signature_verification_algorithms;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|error| format!("TLS setup failed: {error}"))?;

    if let Some(pin) = &trust.pin {
        return with_identity(pin::pinned(builder, pin, algorithms)?, trust);
    }
    let roots = match &trust.ca {
        None => RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        },
        Some(path) => {
            let unreadable = |error: &dyn std::fmt::Display| {
                format!("upstream_tls.ca: cannot read {}: {error}", path.display())
            };
            let mut roots = RootCertStore::empty();
            let certificates =
                CertificateDer::pem_file_iter(path).map_err(|error| unreadable(&error))?;
            for certificate in certificates {
                let certificate = certificate.map_err(|error| unreadable(&error))?;
                roots.add(certificate).map_err(|error| unreadable(&error))?;
            }
            if roots.is_empty() {
                return Err(format!(
                    "upstream_tls.ca: {} contains no certificate",
                    path.display()
                ));
            }
            roots
        }
    };
    with_identity(builder.with_root_certificates(roots), trust)
}

/// Finish a client configuration: with the certificate to present to an upstream
/// that asks for one, if the configuration names one.
fn with_identity(
    builder: ConfigBuilder<ClientConfig, WantsClientCert>,
    trust: &UpstreamTls,
) -> Result<ClientConfig, String> {
    let (Some(cert), Some(key)) = (&trust.client_cert, &trust.client_key) else {
        return Ok(builder.with_no_client_auth());
    };
    let unreadable = |error: &dyn std::fmt::Display| {
        format!(
            "upstream_tls.client_cert: cannot read {}: {error}",
            cert.display()
        )
    };
    let chain = CertificateDer::pem_file_iter(cert)
        .map_err(|error| unreadable(&error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| unreadable(&error))?;
    if chain.is_empty() {
        return Err(format!(
            "upstream_tls.client_cert: {} contains no certificate",
            cert.display()
        ));
    }
    // The PEM reader's error is not shown: nothing derived from the contents of
    // a key file belongs in a message.
    let key_der = PrivateKeyDer::from_pem_file(key).map_err(|_| {
        format!(
            "upstream_tls.client_key: cannot read a private key from {}",
            key.display()
        )
    })?;
    builder.with_client_auth_cert(chain, key_der).map_err(|error| {
        format!("upstream_tls.client_key: the private key cannot be used with this certificate ({error})")
    })
}

/// The TLS settings the proxy uses towards its upstream, read from the files the
/// configuration names. Built once at start and again at each reload, so that
/// requests and the proxy's own checks of the upstream always use the same ones.
pub(crate) fn tls_for(config: &ProxyConfig) -> Result<Arc<ClientConfig>, String> {
    tls_client_config(&config.upstream_tls, upstream_must_be_post_quantum(config)).map(Arc::new)
}

/// What the leg is called after the upstream turned the proxy away as a client.
pub(crate) const REFUSED_AS_CLIENT: &str = "TLS, the upstream refused this proxy as a client";

/// True when the upstream ended the connection with an alert about the
/// certificate this proxy presented as a client, or about its not presenting one.
pub(crate) fn refused_as_client(error: &rustls::Error) -> bool {
    use rustls::AlertDescription as Alert;
    matches!(
        error,
        rustls::Error::AlertReceived(
            Alert::CertificateRequired
                | Alert::BadCertificate
                | Alert::UnsupportedCertificate
                | Alert::CertificateRevoked
                | Alert::CertificateExpired
                | Alert::CertificateUnknown
                | Alert::UnknownCA
                | Alert::AccessDenied
        )
    )
}

/// The HTTP client used for every forwarded request.
pub(crate) fn client(
    config: &ProxyConfig,
    tls: &ClientConfig,
    metrics: Arc<Metrics>,
    leg: Arc<RwLock<String>>,
) -> UpstreamClient {
    let tls = tls.clone();
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_nodelay(true);
    http.set_connect_timeout(Some(config.limits.upstream_timeout));
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1()
        .wrap_connector(http);
    let connector = Observing {
        inner: connector,
        metrics,
        policy: config.policy,
        trust: trust_word(config),
        leg,
    };
    Client::builder(TokioExecutor::new())
        .pool_idle_timeout(POOL_IDLE)
        .build(connector)
}

/// Longest a single observation of the upstream leg may take.
const OBSERVE_LIMIT: Duration = Duration::from_secs(5);
/// Bounds on how long an observation waits to hear whether the upstream accepted
/// the proxy as a client, once the handshake has finished on the proxy's side.
const VERDICT_WAIT: std::ops::RangeInclusive<Duration> =
    Duration::from_millis(100)..=Duration::from_secs(1);

/// What one TLS connection to the upstream negotiated.
pub(crate) struct Observation {
    /// For example `TLS 1.3, X25519MLKEM768, verified`.
    pub(crate) text: String,
    pub(crate) group: Option<Group>,
    pub(crate) version: TlsVersion,
}

/// Whether the proxy keeps looking at the upstream between requests.
///
/// It does so only for its own application behind an inbound proxy. In outbound
/// mode the upstream is someone else's service: every connection to it is a real
/// request's, and an idle sidecar opens none.
pub(crate) fn rechecks_upstream(config: &ProxyConfig) -> bool {
    config.mode == Mode::Inbound && config.upstream.scheme == Scheme::Https
}

/// `verified` or `pinned`: how the upstream's certificate is trusted.
pub(crate) fn trust_word(config: &ProxyConfig) -> &'static str {
    if config.upstream_tls.pin.is_some() {
        "pinned"
    } else {
        "verified"
    }
}

/// Why the upstream leg could not be observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamProblem {
    /// The upstream is plain HTTP: there is no TLS to observe.
    Plaintext,
    /// The TLS handshake was completed, and the upstream then ended the
    /// connection because of the certificate the proxy presented as a client, or
    /// because it presented none.
    RefusedAsClient,
    /// Anything else: unreachable, not trusted, no shared key exchange.
    Failed,
}

/// Make one real TLS handshake to the upstream, with the given settings, and
/// report what was negotiated.
pub(crate) async fn observe_leg(
    config: &ProxyConfig,
    tls: Arc<ClientConfig>,
) -> Result<Observation, UpstreamProblem> {
    use UpstreamProblem::{Failed, Plaintext, RefusedAsClient};
    if config.upstream.scheme != Scheme::Https {
        return Err(Plaintext);
    }
    let name = ServerName::try_from(config.upstream.host.clone()).map_err(|_| Failed)?;
    let limit = config.limits.upstream_timeout.min(OBSERVE_LIMIT);
    let address = (config.upstream.host.as_str(), config.upstream.port);
    let handshake = async {
        let stream = TcpStream::connect(address).await.ok()?;
        TlsConnector::from(tls).connect(name, stream).await.ok()
    };
    let started = tokio::time::Instant::now();
    let mut stream = tokio::time::timeout(limit, handshake)
        .await
        .ok()
        .flatten()
        .ok_or(Failed)?;
    // In TLS 1.3 the handshake is finished on this side before the upstream has
    // looked at the certificate the proxy presented, or noticed it presented none.
    // An upstream that refuses says so at once, so wait about as long as the
    // handshake took. Calling the leg verified when every request over it would
    // be refused would be a false statement.
    let wait = (started.elapsed() * 2).clamp(*VERDICT_WAIT.start(), *VERDICT_WAIT.end());
    let mut first = [0u8; 1];
    match tokio::time::timeout(wait, stream.read(&mut first)).await {
        Ok(Err(error)) => {
            let refused = error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>())
                .is_some_and(refused_as_client);
            return Err(if refused { RefusedAsClient } else { Failed });
        }
        Ok(Ok(0)) => return Err(Failed),
        // Data, or silence: the upstream is waiting for a request.
        Ok(Ok(_)) | Err(_) => {}
    }
    let (_, session) = stream.get_ref();
    let version = match session.protocol_version().ok_or(Failed)? {
        ProtocolVersion::TLSv1_3 => TlsVersion::Tls13,
        _ => TlsVersion::Tls12,
    };
    let group = session
        .negotiated_key_exchange_group()
        .map(|group| Group::from_iana(u16::from(group.name())));
    Ok(Observation {
        text: describe(version, group.as_ref(), trust_word(config)),
        group,
        version,
    })
}

/// One line describing a TLS connection to the upstream.
pub(crate) fn describe(version: TlsVersion, group: Option<&Group>, trust: &str) -> String {
    let group = group.map_or("unknown key exchange", |group| group.name.as_str());
    format!("TLS {version}, {group}, {trust}")
}

/// What is known about the upstream leg before any connection has been observed.
pub(crate) fn initial_leg(config: &ProxyConfig) -> String {
    match config.upstream.scheme {
        Scheme::Http if config.upstream.is_loopback() => "plaintext on loopback".to_string(),
        Scheme::Http => "plaintext over the network".to_string(),
        Scheme::Https => "TLS, not yet observed".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(text: &str) -> ProxyConfig {
        ProxyConfig::from_toml(text).unwrap()
    }

    #[test]
    fn only_an_inbound_proxy_with_a_tls_upstream_keeps_checking_it() {
        let inbound_tls = "version = 1\nupstream = \"https://app.internal\"\ndev_cert = true";
        let inbound_plain = "version = 1\nupstream = \"http://127.0.0.1:3000\"\ndev_cert = true";
        let outbound = "version = 1\nmode = \"outbound\"\nupstream = \"https://api.example\"";
        assert!(rechecks_upstream(&config(inbound_tls)));
        assert!(!rechecks_upstream(&config(inbound_plain)));
        // An idle sidecar must not keep opening connections to someone else's service.
        assert!(!rechecks_upstream(&config(outbound)));
    }
}
