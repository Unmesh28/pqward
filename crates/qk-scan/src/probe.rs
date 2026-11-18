//! One TLS handshake against one target, with a chosen set of key-exchange groups.

use std::time::Duration;

use qk_core::{Group, TlsVersion};
use rustls::pki_types::ServerName;
use rustls::ProtocolVersion;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::target::Target;
use crate::verifier::client_config;

/// Which key-exchange groups the probe offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offer {
    /// Post-quantum groups only, TLS 1.3 only.
    PostQuantumOnly,
    /// What a current browser offers: hybrid first, then classical.
    Default,
    /// Classical groups only.
    ClassicalOnly,
}

/// What a completed handshake showed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connected {
    pub tls_version: TlsVersion,
    pub group: Option<Group>,
    pub leaf_cert_der: Option<Vec<u8>>,
    pub cert_error: Option<String>,
    pub server_header: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Connect,
    Handshake,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeResult {
    Connected(Connected),
    Rejected { detail: String },
    TlsTooOld,
    TimedOut { during: Stage },
    Unreachable { detail: String },
}

#[derive(Debug, Clone)]
pub struct ProbeOptions {
    /// Applied separately to connecting and to the handshake.
    pub timeout: Duration,
    pub fetch_server_header: bool,
}

/// Perform one handshake and report what happened.
pub async fn probe(target: &Target, offer: Offer, opts: &ProbeOptions) -> ProbeResult {
    let rejected = |detail: String| ProbeResult::Rejected { detail };

    let (config, _verifier) = match client_config(offer) {
        Ok(pair) => pair,
        Err(error) => return rejected(error.to_string()),
    };
    let server_name = match ServerName::try_from(target.host.clone()) {
        Ok(name) => name,
        Err(error) => return rejected(error.to_string()),
    };
    let address = (target.host.as_str(), target.port);
    let stream = match tokio::time::timeout(opts.timeout, TcpStream::connect(address)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => return rejected(error.to_string()),
        Err(_) => return rejected("timed out".to_string()),
    };
    let connector = TlsConnector::from(config);
    let tls = match tokio::time::timeout(opts.timeout, connector.connect(server_name, stream)).await
    {
        Ok(Ok(tls)) => tls,
        Ok(Err(error)) => return rejected(error.to_string()),
        Err(_) => return rejected("timed out".to_string()),
    };

    let (_, connection) = tls.get_ref();
    let tls_version = match connection.protocol_version() {
        Some(ProtocolVersion::TLSv1_3) => TlsVersion::Tls13,
        Some(ProtocolVersion::TLSv1_2) => TlsVersion::Tls12,
        other => return rejected(format!("unexpected protocol version {other:?}")),
    };
    ProbeResult::Connected(Connected {
        tls_version,
        group: connection
            .negotiated_key_exchange_group()
            .map(|group| Group::from_iana(u16::from(group.name()))),
        leaf_cert_der: connection
            .peer_certificates()
            .and_then(|chain| chain.first())
            .map(|leaf| leaf.as_ref().to_vec()),
        cert_error: None,
        server_header: None,
    })
}
