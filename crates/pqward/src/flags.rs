//! Command-line flags shared by `proxy` and `doctor`, and how they combine with a
//! configuration file.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Args;
use pqward_proxy::{Mode, Policy, ProxyConfig, Settings};

#[derive(Args, Clone)]
pub struct ProxyFlags {
    /// Configuration file. Flags given on the command line override it.
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Outbound mode: accept plain HTTP from an application on this machine and
    /// make the TLS connection out to a remote https:// service.
    #[arg(long)]
    pub outbound: bool,

    /// Address to accept connections on. Default 0.0.0.0:8443, or 127.0.0.1:8080
    /// in outbound mode.
    #[arg(long, value_name = "ADDR")]
    pub listen: Option<SocketAddr>,

    /// The application to forward to, for example http://127.0.0.1:3000.
    #[arg(long = "to", value_name = "URL")]
    pub to: Option<String>,

    /// Certificate chain for the listener, PEM.
    #[arg(long, value_name = "PATH", requires = "key")]
    pub cert: Option<PathBuf>,

    /// Private key for the certificate, PEM.
    #[arg(long, value_name = "PATH", requires = "cert")]
    pub key: Option<PathBuf>,

    /// Use a self-signed certificate made at start. For local trials only.
    #[arg(long, conflicts_with_all = ["cert", "key"])]
    pub dev_cert: bool,

    /// Inbound: accept only clients that present a certificate issued by an
    /// authority in this PEM file, such as the `ca.pem` made by `pki init`.
    #[arg(long, value_name = "PATH", conflicts_with = "outbound")]
    pub client_ca: Option<PathBuf>,

    /// `prefer` accepts older clients and counts them; `require` turns them away.
    #[arg(long, value_name = "POLICY")]
    pub policy: Option<Policy>,

    /// Address for /healthz and /metrics. Default 127.0.0.1:9090.
    #[arg(long, value_name = "ADDR")]
    pub admin_listen: Option<SocketAddr>,

    /// A private certificate authority to trust for an https:// upstream.
    #[arg(long, value_name = "PATH")]
    pub upstream_ca: Option<PathBuf>,

    /// Trust only this public key for an https:// upstream: sha256:<64 hex>.
    #[arg(long, value_name = "PIN")]
    pub upstream_pin: Option<String>,

    /// A certificate to present to an https:// upstream that asks for one, PEM.
    #[arg(long, value_name = "PATH", requires = "upstream_client_key")]
    pub upstream_client_cert: Option<PathBuf>,

    /// Private key for the upstream client certificate, PEM.
    #[arg(long, value_name = "PATH", requires = "upstream_client_cert")]
    pub upstream_client_key: Option<PathBuf>,
}

impl ProxyFlags {
    /// The configuration these flags describe, on top of the file if one was named.
    pub fn build(&self) -> Result<ProxyConfig, String> {
        let from_file = match &self.config {
            None => Settings::default(),
            Some(path) => {
                let text = std::fs::read_to_string(path)
                    .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
                Settings::from_toml(&text)
                    .map_err(|error| format!("{}: {error}", path.display()))?
            }
        };
        let mut from_flags = Settings {
            mode: self.outbound.then_some(Mode::Outbound),
            listen: self.listen,
            upstream: self.to.clone(),
            policy: self.policy,
            cert: self.cert.clone(),
            key: self.key.clone(),
            dev_cert: self.dev_cert.then_some(true),
            client_ca: self.client_ca.clone(),
            admin_listen: self.admin_listen,
            ..Settings::default()
        };
        from_flags.upstream_tls.ca = self.upstream_ca.clone();
        from_flags.upstream_tls.pin = self.upstream_pin.clone();
        from_flags.upstream_tls.client_cert = self.upstream_client_cert.clone();
        from_flags.upstream_tls.client_key = self.upstream_client_key.clone();
        from_file
            .overlay(from_flags)
            .build()
            .map_err(|error| error.to_string())
    }
}
