//! Reads what an SSH server offers for key exchange.
//!
//! SSH servers announce their algorithms in the clear, before any cryptography
//! starts, in a message called KEXINIT. Reading it needs no login and no keys:
//! this module sends only its own identification line, reads the server's offer,
//! and disconnects. Everything read here comes from an untrusted server.

use std::net::SocketAddr;
use std::time::Duration;

use pqward_core::{
    Finding, Group, GroupClass, Impersonation, Protection, Protocol, TargetReport, UnknownReason,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use crate::fix::fix_for;
use crate::probe::{connect_first, ConnectFailure};
use crate::target::Target;

/// Key exchanges that resist a quantum attacker. All of them are hybrids.
const POST_QUANTUM_KEX: [&str; 5] = [
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
];

/// Entries in the key-exchange list that are signals between implementations,
/// not key exchanges.
const NOT_KEY_EXCHANGES: [&str; 4] = [
    "ext-info-s",
    "ext-info-c",
    "kex-strict-s-v00@openssh.com",
    "kex-strict-c-v00@openssh.com",
];

/// RFC 4253 allows other lines before the identification line.
const MAX_PREAMBLE_LINES: usize = 20;
/// RFC 4253, section 4.2: an identification line is at most 255 bytes.
const MAX_LINE_BYTES: u64 = 255;
/// Far above any real KEXINIT, far below anything worth allocating for.
const MAX_PACKET_BYTES: usize = 256 * 1024;
/// More names than any real server sends. Beyond this the list is not believed.
const MAX_NAMES: usize = 256;
const SSH_MSG_KEXINIT: u8 = 20;
const NOT_SSH: &str = "No SSH service answered on this port";

/// What the server announced.
pub(crate) struct Offer {
    /// The software part of the identification line, for example `OpenSSH_10.0`.
    software: Option<String>,
    kex: Vec<String>,
    host_keys: Vec<String>,
}

pub(crate) enum Outcome {
    Offered(Offer),
    /// Something answered, but not with SSH.
    NotSsh(&'static str),
    Unreachable(String),
    ConnectTimedOut,
}

/// Connect, read the server's offer and disconnect.
pub(crate) async fn probe(
    addresses: &[SocketAddr],
    timeout: Duration,
) -> (Outcome, Option<SocketAddr>) {
    let stream = match connect_first(addresses, timeout).await {
        Ok(stream) => stream,
        Err(ConnectFailure::Unreachable(detail)) => return (Outcome::Unreachable(detail), None),
        Err(ConnectFailure::TimedOut) => return (Outcome::ConnectTimedOut, None),
    };
    let address = stream.peer_addr().ok();
    let outcome = match tokio::time::timeout(timeout, read_offer(stream)).await {
        Ok(Some(offer)) => Outcome::Offered(offer),
        Ok(None) => Outcome::NotSsh(NOT_SSH),
        Err(_) => Outcome::NotSsh("no reply from an SSH service"),
    };
    (outcome, address)
}

/// `None` whenever what arrives is not a well-formed SSH greeting and KEXINIT.
async fn read_offer(stream: tokio::net::TcpStream) -> Option<Offer> {
    let mut stream = BufReader::new(stream);

    let mut software = None;
    let mut greeted = false;
    for _ in 0..=MAX_PREAMBLE_LINES {
        let mut line = Vec::new();
        let read = (&mut stream)
            .take(MAX_LINE_BYTES)
            .read_until(b'\n', &mut line)
            .await
            .ok()?;
        if read == 0 || !line.ends_with(b"\n") {
            return None;
        }
        if let Some(rest) = line.strip_prefix(b"SSH-") {
            software = software_name(rest);
            greeted = true;
            break;
        }
    }
    if !greeted {
        return None;
    }

    let ours = format!("SSH-2.0-pqward_{}\r\n", env!("CARGO_PKG_VERSION"));
    stream.get_mut().write_all(ours.as_bytes()).await.ok()?;

    let length = usize::try_from(stream.read_u32().await.ok()?).ok()?;
    if !(2..=MAX_PACKET_BYTES).contains(&length) {
        return None;
    }
    let mut packet = vec![0u8; length];
    stream.read_exact(&mut packet).await.ok()?;
    let padding = usize::from(*packet.first()?);
    let payload = packet.get(1..length.checked_sub(padding)?)?;
    let (kex, host_keys) = parse_kexinit(payload)?;
    Some(Offer {
        software,
        kex,
        host_keys,
    })
}

/// The software name from the rest of an identification line (`2.0-OpenSSH_10.0 ...`).
fn software_name(rest: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(rest).ok()?;
    let (_protocol, software) = text.trim_end().split_once('-')?;
    let name: String = software
        .split(' ')
        .next()?
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(64)
        .collect();
    (!name.is_empty()).then_some(name)
}

/// The key exchanges and host key types from a KEXINIT payload, or `None` if the
/// payload is not one.
pub(crate) fn parse_kexinit(payload: &[u8]) -> Option<(Vec<String>, Vec<String>)> {
    let (&kind, rest) = payload.split_first()?;
    if kind != SSH_MSG_KEXINIT {
        return None;
    }
    // A 16-byte random cookie, then ten name-lists; the first two are wanted.
    let rest = rest.get(16..)?;
    let (kex, rest) = name_list(rest)?;
    let (host_keys, _) = name_list(rest)?;
    Some((kex, host_keys))
}

/// One SSH name-list: a 32-bit length, then comma-separated ASCII names.
fn name_list(bytes: &[u8]) -> Option<(Vec<String>, &[u8])> {
    let length = usize::try_from(u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?)).ok()?;
    let list = bytes.get(4..4usize.checked_add(length)?)?;
    let rest = bytes.get(4 + length..)?;
    let text = std::str::from_utf8(list).ok()?;
    let mut names: Vec<String> = Vec::new();
    for name in text.split(',') {
        let usable =
            !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_graphic());
        // A name the server repeats is still one name.
        if usable && !names.iter().any(|seen| seen == name) {
            if names.len() == MAX_NAMES {
                return None;
            }
            names.push(name.to_string());
        }
    }
    Some((names, rest))
}

/// Which clients end up with a post-quantum key exchange, given what is offered.
/// In SSH the client's order of preference decides, so "offered" is not "used".
fn who_gets_it(offered: &[String]) -> Option<&'static str> {
    let offers = |prefix: &str| offered.iter().any(|name| name.starts_with(prefix));
    if offers("sntrup761x25519-sha512") {
        // In OpenSSH's default list since 9.0, ahead of every classical exchange.
        Some("the client; OpenSSH 9.0 and later pick a post-quantum key exchange by default")
    } else if offers("mlkem768x25519-sha256") {
        // Added in OpenSSH 9.9.
        Some("the client; OpenSSH 9.9 and later pick this one by default, OpenSSH 9.0 to 9.8 get a classical one")
    } else if offered
        .iter()
        .any(|name| POST_QUANTUM_KEX.contains(&name.as_str()))
    {
        Some(
            "the client; no OpenSSH release supports these, so OpenSSH clients get a classical one",
        )
    } else {
        None
    }
}

/// Turn what was read into a report.
pub(crate) fn assess(target: &Target, outcome: Outcome) -> TargetReport {
    let unknown = |reason, detail: &str| TargetReport {
        protocol: Protocol::Ssh,
        ..TargetReport::unknown(target.to_string(), reason, Some(detail.to_string()))
    };
    let offer = match outcome {
        Outcome::Offered(offer) => offer,
        Outcome::NotSsh(detail) => return unknown(UnknownReason::HandshakeFailed, detail),
        Outcome::Unreachable(detail) => return unknown(UnknownReason::Unreachable, &detail),
        Outcome::ConnectTimedOut => {
            return unknown(UnknownReason::Unreachable, "no answer in time")
        }
    };

    let kex: Vec<String> = offer
        .kex
        .into_iter()
        .filter(|name| !NOT_KEY_EXCHANGES.contains(&name.as_str()))
        .collect();
    let post_quantum = kex
        .iter()
        .find(|name| POST_QUANTUM_KEX.contains(&name.as_str()));
    let classical_offered = kex
        .iter()
        .any(|name| !POST_QUANTUM_KEX.contains(&name.as_str()));

    let mut report = TargetReport {
        protocol: Protocol::Ssh,
        recorded_traffic: if post_quantum.is_some() {
            Protection::Protected
        } else {
            Protection::NotProtected
        },
        unknown_reason: None,
        detail: None,
        // SSH key exchanges have names, not numbers: the code point is left at zero.
        pq_group: post_quantum.map(|name| {
            Finding::observed(Group {
                name: name.clone(),
                iana_id: 0,
                class: GroupClass::PostQuantumHybrid,
            })
        }),
        classical_accepted: Some(classical_offered),
        note: who_gets_it(&kex).map(str::to_string),
        // No post-quantum host key type is standardized, so every server is here.
        impersonation: Impersonation::NotYet,
        server_software: offer.software.map(Finding::inferred),
        ssh_host_keys: Some(Finding::observed(offer.host_keys)),
        ssh_kex: Some(Finding::observed(kex)),
        ..TargetReport::unknown(target.to_string(), UnknownReason::HandshakeFailed, None)
    };
    report.fix = fix_for(&report);
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_payloads_that_are_not_kexinit() {
        assert!(parse_kexinit(&[]).is_none());
        assert!(parse_kexinit(&[21; 40]).is_none());
        assert!(parse_kexinit(&[20; 10]).is_none());
        // A name-list that claims more bytes than there are.
        let mut payload = vec![20u8; 17];
        payload.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, b'a']);
        assert!(parse_kexinit(&payload).is_none());
    }

    #[test]
    fn reads_the_first_two_name_lists() {
        let mut payload = vec![20u8];
        payload.extend_from_slice(&[0u8; 16]);
        for list in ["mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519"] {
            payload.extend_from_slice(&u32::try_from(list.len()).unwrap().to_be_bytes());
            payload.extend_from_slice(list.as_bytes());
        }
        let (kex, host_keys) = parse_kexinit(&payload).unwrap();
        assert_eq!(kex, ["mlkem768x25519-sha256", "curve25519-sha256"]);
        assert_eq!(host_keys, ["ssh-ed25519"]);
    }

    #[test]
    fn names_with_control_characters_are_dropped() {
        let (names, _) = name_list(b"\x00\x00\x00\x0ba,b\x1b[31m,c d").unwrap();
        assert_eq!(names, ["a"]);
    }

    #[test]
    fn repeated_names_count_once_and_too_many_names_is_not_a_list() {
        let (names, _) = name_list(b"\x00\x00\x00\x05a,a,b").unwrap();
        assert_eq!(names, ["a", "b"]);

        let many: Vec<String> = (0..=MAX_NAMES).map(|index| format!("k{index}")).collect();
        let joined = many.join(",");
        let mut bytes = u32::try_from(joined.len()).unwrap().to_be_bytes().to_vec();
        bytes.extend_from_slice(joined.as_bytes());
        assert!(name_list(&bytes).is_none());
    }

    #[test]
    fn software_name_is_cleaned() {
        assert_eq!(
            software_name(b"2.0-OpenSSH_10.0 Debian-3\r\n").as_deref(),
            Some("OpenSSH_10.0")
        );
        assert_eq!(software_name(b"2.0-\r\n"), None);
        assert_eq!(software_name(b"garbage"), None);
    }
}
