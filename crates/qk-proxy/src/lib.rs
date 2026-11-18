//! A TLS-terminating reverse proxy that offers post-quantum key exchange to clients
//! of an application that cannot be upgraded itself.
//!
//! The proxy sees plaintext at its termination point. Its two legs, client to proxy
//! and proxy to upstream, are separate connections and are reported separately.

mod admin;
mod body;
mod config;
mod connector;
mod forward;
#[doc(hidden)]
pub mod fuzzing;
mod lifetime;
mod metrics;
mod pin;
mod progress;
mod server;
mod tls;
mod tunnel;
mod upstream;

pub use admin::serve_admin;
pub use config::{
    CertSource, ConfigError, Limits, Mode, Policy, ProxyConfig, Scheme, Settings, Upstream,
    UpstreamTls,
};
pub use metrics::{parse_snapshot, Metrics, Snapshot};
pub use pin::spki_pin;
pub use server::{start, Running, StartError};
pub use tls::{
    certificate_expiry, check_client_ca, dev_certificate_der, key_file_warnings, server_config,
    TlsError,
};

pub use upstream::UpstreamProblem;

/// Make one real TLS handshake to an `https` upstream, with the trust and the
/// client certificate the configuration gives it, and describe what was
/// negotiated.
pub async fn observe_upstream(config: &ProxyConfig) -> Result<String, UpstreamProblem> {
    let tls = upstream::tls_for(config).map_err(|_| UpstreamProblem::Failed)?;
    upstream::observe_leg(config, tls)
        .await
        .map(|observed| observed.text)
}
