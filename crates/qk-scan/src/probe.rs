//! One TLS handshake against one target, with a chosen set of key-exchange groups.

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::Duration;

use qk_core::{Group, TlsVersion};
use rustls::pki_types::ServerName;
use rustls::{AlertDescription, InvalidMessage, PeerIncompatible, ProtocolVersion};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

use crate::http::server_header;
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

/// Longest wait for a reply to the server-software request.
const SERVER_HEADER_LIMIT: Duration = Duration::from_secs(3);

/// Shown when the peer answers with something other than TLS.
const NOT_TLS: &str = "No TLS service answered on this port";

/// Perform one handshake and report what happened.
pub async fn probe(target: &Target, offer: Offer, opts: &ProbeOptions) -> ProbeResult {
    let rejected = |detail: String| ProbeResult::Rejected { detail };

    let (config, verifier) = match client_config(offer) {
        Ok(pair) => pair,
        Err(error) => return rejected(error.to_string()),
    };
    let server_name = match ServerName::try_from(target.host.clone()) {
        Ok(name) => name,
        Err(error) => return rejected(error.to_string()),
    };

    let lookup = tokio::net::lookup_host((target.host.as_str(), target.port));
    let addresses: Vec<SocketAddr> = match tokio::time::timeout(opts.timeout, lookup).await {
        Ok(Ok(addresses)) => addresses.collect(),
        Ok(Err(error)) => {
            return ProbeResult::Unreachable {
                detail: format!("could not resolve host name: {error}"),
            }
        }
        Err(_) => {
            return ProbeResult::TimedOut {
                during: Stage::Connect,
            }
        }
    };
    let stream = match connect_first(&addresses, opts.timeout).await {
        Ok(stream) => stream,
        Err(result) => return result,
    };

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
            leaf_cert_der: connection
                .peer_certificates()
                .and_then(|chain| chain.first())
                .map(|leaf| leaf.as_ref().to_vec()),
            cert_error: verifier.take_error(),
            server_header: None,
        }
    };
    if opts.fetch_server_header {
        let limit = opts.timeout.min(SERVER_HEADER_LIMIT);
        connected.server_header = server_header(&mut tls, &target.host, limit).await;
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
) -> Result<TcpStream, ProbeResult> {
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
        Some(detail) => ProbeResult::Unreachable { detail },
        None if addresses.is_empty() => ProbeResult::Unreachable {
            detail: "host name did not resolve to any address".to_string(),
        },
        None => ProbeResult::TimedOut {
            during: Stage::Connect,
        },
    })
}

/// Turn a failed handshake into a result a report can explain.
fn classify_handshake_error(error: &std::io::Error, offer: Offer) -> ProbeResult {
    let rejected = |detail: String| ProbeResult::Rejected { detail };
    let Some(tls_error) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    else {
        return match error.kind() {
            ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe => {
                rejected("server closed the connection during the handshake".to_string())
            }
            _ => rejected(error.to_string()),
        };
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

    use qk_testpeer::{spawn, Spec};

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
        assert!(matches!(result, Err(ProbeResult::Unreachable { .. })));
    }
}
