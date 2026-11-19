//! One TLS handshake against one target, with a chosen set of key-exchange groups.

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use pqward_core::{Group, TlsVersion};
use rustls::pki_types::ServerName;
use rustls::{AlertDescription, ClientConfig, InvalidMessage, PeerIncompatible, ProtocolVersion};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

use crate::http::server_header;
use crate::target::Target;
use crate::verifier::{client_config, RecordingVerifier};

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
    /// Name of the negotiated cipher suite, for example `TLS13_AES_256_GCM_SHA384`.
    pub cipher_suite: Option<String>,
    pub leaf_cert_der: Option<Vec<u8>>,
    /// The other certificates the server sent, in the order it sent them.
    pub intermediates_der: Vec<Vec<u8>>,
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
    /// The peer answered in TLS and refused: an alert, or an incompatible reply.
    Rejected {
        detail: String,
    },
    /// The connection ended during the handshake with no TLS reply. This is not
    /// evidence of a refusal: a device in front of the server may have cut it.
    Aborted {
        detail: String,
    },
    TlsTooOld,
    /// The probe was deliberately not made.
    Skipped,
    TimedOut {
        during: Stage,
    },
    Unreachable {
        detail: String,
    },
}

/// Why no TCP connection could be made. Kept small so it is cheap to return.
#[derive(Debug)]
pub(crate) enum ConnectFailure {
    Unreachable(String),
    TimedOut,
}

impl From<ConnectFailure> for ProbeResult {
    fn from(failure: ConnectFailure) -> Self {
        match failure {
            ConnectFailure::Unreachable(detail) => ProbeResult::Unreachable { detail },
            ConnectFailure::TimedOut => ProbeResult::TimedOut {
                during: Stage::Connect,
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProbeOptions {
    /// Applied separately to connecting and to the handshake.
    pub timeout: Duration,
    pub fetch_server_header: bool,
}

/// Longest wait for a reply to the server-software request.
const SERVER_HEADER_LIMIT: Duration = Duration::from_secs(3);

/// Shown when the peer answers with something other than TLS.
const NOT_TLS: &str = "No TLS service answered on this port";

/// Perform one handshake and report what happened.
pub async fn probe(target: &Target, offer: Offer, opts: &ProbeOptions) -> ProbeResult {
    match resolve(target, opts.timeout).await {
        Ok(addresses) => probe_addresses(target, &addresses, offer, opts).await.0,
        Err(failure) => failure.into(),
    }
}

/// Look up the addresses of a target.
pub(crate) async fn resolve(
    target: &Target,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, ConnectFailure> {
    let lookup = tokio::net::lookup_host((target.host.as_str(), target.port));
    match tokio::time::timeout(timeout, lookup).await {
        Ok(Ok(addresses)) => Ok(addresses.collect()),
        Ok(Err(error)) => Err(ConnectFailure::Unreachable(format!(
            "could not resolve host name: {error}"
        ))),
        Err(_) => Err(ConnectFailure::TimedOut),
    }
}

/// Perform one handshake against the first of `addresses` that accepts a connection.
/// Also returns that address, so later probes of the same target can be made to it.
pub(crate) async fn probe_addresses(
    target: &Target,
    addresses: &[SocketAddr],
    offer: Offer,
    opts: &ProbeOptions,
) -> (ProbeResult, Option<SocketAddr>) {
    let rejected = |detail: String| ProbeResult::Rejected { detail };

    let (config, verifier) = match client_config(offer) {
        Ok(pair) => pair,
        Err(error) => return (rejected(error.to_string()), None),
    };
    let server_name = match ServerName::try_from(target.host.clone()) {
        Ok(name) => name,
        Err(error) => return (rejected(error.to_string()), None),
    };
    let stream = match connect_first(addresses, opts.timeout).await {
        Ok(stream) => stream,
        Err(failure) => return (failure.into(), None),
    };
    let address = stream.peer_addr().ok();
    (
        handshake(target, server_name, stream, config, &verifier, offer, opts).await,
        address,
    )
}

async fn handshake(
    target: &Target,
    server_name: ServerName<'static>,
    stream: TcpStream,
    config: Arc<ClientConfig>,
    verifier: &RecordingVerifier,
    offer: Offer,
    opts: &ProbeOptions,
) -> ProbeResult {
    let rejected = |detail: String| ProbeResult::Rejected { detail };
    let connector = TlsConnector::from(config);
    let mut tls =
        match tokio::time::timeout(opts.timeout, connector.connect(server_name, stream)).await {
            Ok(Ok(tls)) => tls,
            Ok(Err(error)) => return classify_handshake_error(&error, offer),
            Err(_) => {
                return ProbeResult::TimedOut {
                    during: Stage::Handshake,
                }
            }
        };

    let mut connected = {
        let (_, connection) = tls.get_ref();
        let tls_version = match connection.protocol_version() {
            Some(ProtocolVersion::TLSv1_3) => TlsVersion::Tls13,
            Some(ProtocolVersion::TLSv1_2) => TlsVersion::Tls12,
            other => return rejected(format!("unexpected protocol version {other:?}")),
        };
        Connected {
            tls_version,
            group: connection
                .negotiated_key_exchange_group()
                .map(|group| Group::from_iana(u16::from(group.name()))),
            // rustls spells TLS 1.3 suites `TLS13_...`; the registered names, which
            // other tools match on, begin `TLS_`.
            cipher_suite: connection.negotiated_cipher_suite().map(|suite| {
                let name = format!("{:?}", suite.suite());
                match name.strip_prefix("TLS13_") {
                    Some(rest) => format!("TLS_{rest}"),
                    None => name,
                }
            }),
            leaf_cert_der: connection
                .peer_certificates()
                .and_then(|chain| chain.first())
                .map(|leaf| leaf.as_ref().to_vec()),
            intermediates_der: connection
                .peer_certificates()
                .map(|chain| {
                    chain
                        .iter()
                        .skip(1)
                        .map(|certificate| certificate.as_ref().to_vec())
                        .collect()
                })
                .unwrap_or_default(),
            cert_error: verifier.take_error(),
            server_header: None,
        }
    };
    if opts.fetch_server_header {
        let limit = opts.timeout.min(SERVER_HEADER_LIMIT);
        connected.server_header = server_header(&mut tls, &target.host, target.port, limit).await;
    }
    ProbeResult::Connected(connected)
}

/// Connect to the first address that answers, within one shared time budget.
///
/// Each address gets an equal share of the time left, so one silent address
/// (a blackholed IPv6 route, say) cannot use up the budget of the others.
pub(crate) async fn connect_first(
    addresses: &[SocketAddr],
    timeout: Duration,
) -> Result<TcpStream, ConnectFailure> {
    let deadline = Instant::now() + timeout;
    let mut refusal = None;
    for (index, address) in addresses.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let left = u32::try_from(addresses.len() - index).unwrap_or(u32::MAX);
        match tokio::time::timeout(remaining / left, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => refusal = Some(error.to_string()),
            Err(_) => {}
        }
    }
    Err(match refusal {
        Some(detail) => ConnectFailure::Unreachable(detail),
        None if addresses.is_empty() => {
            ConnectFailure::Unreachable("host name did not resolve to any address".to_string())
        }
        None => ConnectFailure::TimedOut,
    })
}

/// Turn a failed handshake into a result a report can explain.
fn classify_handshake_error(error: &std::io::Error, offer: Offer) -> ProbeResult {
    let rejected = |detail: String| ProbeResult::Rejected { detail };
    let Some(tls_error) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    else {
        // No TLS-level answer at all. Who ended the connection is not knowable from here.
        let detail = match error.kind() {
            ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe => {
                "connection closed during the handshake".to_string()
            }
            _ => error.to_string(),
        };
        return ProbeResult::Aborted { detail };
    };
    let version_refused = matches!(
        tls_error,
        rustls::Error::AlertReceived(AlertDescription::ProtocolVersion)
            | rustls::Error::PeerIncompatible(PeerIncompatible::ServerDoesNotSupportTls12Or13)
    );
    match tls_error {
        // A post-quantum-only probe speaks TLS 1.3 only, so a version refusal
        // there says nothing about how old the server is.
        _ if version_refused && offer != Offer::PostQuantumOnly => ProbeResult::TlsTooOld,
        rustls::Error::InvalidMessage(InvalidMessage::InvalidContentType) => {
            rejected(NOT_TLS.to_string())
        }
        rustls::Error::AlertReceived(alert) => {
            rejected(format!("server refused the handshake ({alert:?})"))
        }
        other => rejected(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use pqward_testpeer::{spawn, Spec};

    use super::*;

    #[tokio::test]
    async fn falls_back_to_the_next_address() {
        let peer = spawn(Spec::default()).await;
        let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let stream = connect_first(&[dead, peer.addr], Duration::from_millis(800)).await;
        assert!(stream.is_ok());
    }

    #[tokio::test]
    async fn no_addresses_is_unreachable() {
        let result = connect_first(&[], Duration::from_millis(800)).await;
        assert!(matches!(result, Err(ConnectFailure::Unreachable(_))));
    }
}
