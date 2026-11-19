// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use pqward_core::{Evidence, Impersonation, Protection, Protocol, TargetReport, UnknownReason};
use pqward_scan::{scan_target, ScanOptions, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Clone)]
enum Server {
    /// A well-behaved server offering these key exchanges.
    Offers(&'static [&'static str]),
    /// As above, after two lines of text that SSH allows before the banner.
    OffersAfterPreamble(&'static [&'static str]),
    Garbage,
    /// A banner, then a packet claiming to be four gibibytes long.
    HugePacket,
    /// A banner, then half a packet.
    Truncated,
    /// Accepts the connection and waits for the client to speak first, as TLS does.
    Silent,
}

fn name_list(names: &[&str]) -> Vec<u8> {
    let joined = names.join(",");
    let mut out = u32::try_from(joined.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(joined.as_bytes());
    out
}

/// A complete SSH_MSG_KEXINIT packet.
fn kexinit(kex: &[&str]) -> Vec<u8> {
    let mut payload = vec![20u8];
    payload.extend_from_slice(&[7u8; 16]);
    payload.extend(name_list(kex));
    payload.extend(name_list(&["ssh-ed25519", "rsa-sha2-512"]));
    for _ in 0..4 {
        payload.extend(name_list(&["aes256-gcm@openssh.com"]));
    }
    for _ in 0..4 {
        payload.extend(name_list(&[]));
    }
    payload.extend_from_slice(&[0, 0, 0, 0, 0]);
    let padding = 8 - (payload.len() + 5) % 8 + 4;
    let mut packet = u32::try_from(payload.len() + padding + 1)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    packet.push(u8::try_from(padding).unwrap());
    packet.extend(payload);
    packet.extend(std::iter::repeat_n(0u8, padding));
    packet
}

async fn serve(server: Server) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let server = server.clone();
            tokio::spawn(async move {
                let banner = b"SSH-2.0-OpenSSH_10.0\r\n";
                match server {
                    Server::Offers(kex) => {
                        let _ = stream.write_all(banner).await;
                        let _ = stream.write_all(&kexinit(kex)).await;
                    }
                    Server::OffersAfterPreamble(kex) => {
                        let _ = stream
                            .write_all(b"Authorised use only.\r\nSecond line.\r\n")
                            .await;
                        let _ = stream.write_all(banner).await;
                        let _ = stream.write_all(&kexinit(kex)).await;
                    }
                    Server::Garbage => {
                        let _ = stream
                            .write_all(&[0xde, 0xad, 0xbe, 0xef].repeat(200))
                            .await;
                    }
                    Server::HugePacket => {
                        let _ = stream.write_all(banner).await;
                        let _ = stream.write_all(&[0xff, 0xff, 0xff, 0xff, 4, 20]).await;
                    }
                    Server::Truncated => {
                        let _ = stream.write_all(banner).await;
                        let packet = kexinit(&["curve25519-sha256"]);
                        let _ = stream.write_all(&packet[..packet.len() / 2]).await;
                    }
                    Server::Silent => {}
                }
                // Keep the connection open, as a real server would.
                let mut sink = [0u8; 256];
                while matches!(stream.read(&mut sink).await, Ok(read) if read > 0) {}
            });
        }
    });
    addr
}

async fn scan(server: Server) -> (TargetReport, Duration) {
    let addr = serve(server).await;
    let target = Target::parse(&format!("ssh://127.0.0.1:{}", addr.port())).unwrap();
    assert_eq!(target.protocol, Protocol::Ssh);
    let options = ScanOptions {
        timeout: Duration::from_millis(800),
        concurrency: 1,
        probe_classical: true,
    };
    let started = Instant::now();
    (scan_target(&target, &options).await, started.elapsed())
}

const MODERN: &[&str] = &[
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "curve25519-sha256",
    "ecdh-sha2-nistp256",
    "ext-info-s",
    "kex-strict-s-v00@openssh.com",
];
const CLASSICAL: &[&str] = &[
    "curve25519-sha256",
    "ecdh-sha2-nistp256",
    "diffie-hellman-group14-sha256",
];

#[tokio::test]
async fn a_server_offering_post_quantum_key_exchange_is_protected() {
    let (report, _) = scan(Server::Offers(MODERN)).await;
    assert_eq!(report.protocol, Protocol::Ssh);
    assert!(
        report.target.starts_with("ssh://127.0.0.1:"),
        "{}",
        report.target
    );
    assert_eq!(report.recorded_traffic, Protection::Protected);
    let group = report.pq_group.unwrap();
    assert_eq!(group.value.name, "mlkem768x25519-sha256");
    assert_eq!(group.evidence, Evidence::Observed);
    assert_eq!(report.classical_accepted, Some(true));
    assert_eq!(
        report.ssh_kex.unwrap().value.len(),
        4,
        "pseudo-algorithms are not key exchanges"
    );
    assert_eq!(
        report.ssh_host_keys.unwrap().value,
        ["ssh-ed25519", "rsa-sha2-512"]
    );
    assert_eq!(report.impersonation, Impersonation::NotYet);
    let software = report.server_software.unwrap();
    assert_eq!(software.value, "OpenSSH_10.0");
    assert_eq!(software.evidence, Evidence::Inferred);
    assert_eq!(report.fix, None);
    assert!(report.address.is_some());
}

#[tokio::test]
async fn a_server_offering_only_classical_key_exchange_is_not_protected() {
    let (report, _) = scan(Server::Offers(CLASSICAL)).await;
    assert_eq!(report.recorded_traffic, Protection::NotProtected);
    assert_eq!(report.pq_group, None);
    assert!(report
        .fix
        .unwrap()
        .starts_with("Upgrade the SSH server to OpenSSH 9.0 or later"));
}

#[tokio::test]
async fn a_server_offering_only_post_quantum_key_exchange_accepts_nothing_classical() {
    let (report, _) = scan(Server::Offers(&[
        "sntrup761x25519-sha512@openssh.com",
        "ext-info-s",
    ]))
    .await;
    assert_eq!(report.recorded_traffic, Protection::Protected);
    assert_eq!(
        report.pq_group.unwrap().value.name,
        "sntrup761x25519-sha512@openssh.com"
    );
    assert_eq!(report.classical_accepted, Some(false));
}

#[tokio::test]
async fn text_before_the_banner_is_skipped() {
    let (report, _) = scan(Server::OffersAfterPreamble(MODERN)).await;
    assert_eq!(report.recorded_traffic, Protection::Protected);
}

#[tokio::test]
async fn things_that_are_not_ssh_cannot_be_assessed_and_do_not_hang() {
    for server in [
        Server::Garbage,
        Server::HugePacket,
        Server::Truncated,
        Server::Silent,
    ] {
        let (report, took) = scan(server).await;
        assert_eq!(report.recorded_traffic, Protection::Unknown);
        assert_eq!(report.unknown_reason, Some(UnknownReason::HandshakeFailed));
        assert!(report.detail.is_some());
        assert!(took < Duration::from_secs(2), "{took:?}");
    }
}

#[tokio::test]
async fn a_closed_port_is_unreachable() {
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let target = Target::parse(&format!("ssh://127.0.0.1:{port}")).unwrap();
    let options = ScanOptions {
        timeout: Duration::from_millis(800),
        concurrency: 1,
        probe_classical: true,
    };
    let report = scan_target(&target, &options).await;
    assert_eq!(report.unknown_reason, Some(UnknownReason::Unreachable));
    assert_eq!(report.protocol, Protocol::Ssh);
}

#[test]
fn ssh_targets_parse_and_print() {
    let target = Target::parse("ssh://Git.Example.com").unwrap();
    assert_eq!((target.host.as_str(), target.port), ("git.example.com", 22));
    assert_eq!(target.to_string(), "ssh://git.example.com:22");
    assert_eq!(
        Target::parse("ssh://[2001:db8::1]:2222")
            .unwrap()
            .to_string(),
        "ssh://[2001:db8::1]:2222"
    );
    assert_eq!(
        Target::parse("example.com").unwrap().protocol,
        Protocol::Tls
    );
    assert!(Target::parse("ssh://").is_err());
    assert!(
        Target::parse("ssh://user@host").is_ok(),
        "a user name is ignored"
    );
}

async fn note(kex: &'static [&'static str]) -> String {
    let (report, _) = scan(Server::Offers(kex)).await;
    assert_eq!(report.recorded_traffic, Protection::Protected);
    report.note.unwrap()
}

#[tokio::test]
async fn who_gets_the_post_quantum_exchange_depends_on_what_is_offered() {
    assert_eq!(
        note(&["sntrup761x25519-sha512", "curve25519-sha256"]).await,
        "the client; OpenSSH 9.0 and later pick a post-quantum key exchange by default"
    );
    assert_eq!(
        note(MODERN).await,
        "the client; OpenSSH 9.0 and later pick a post-quantum key exchange by default"
    );
    assert_eq!(
        note(&["mlkem768x25519-sha256", "curve25519-sha256"]).await,
        "the client; OpenSSH 9.9 and later pick this one by default, OpenSSH 9.0 to 9.8 get a classical one"
    );
    assert_eq!(
        note(&[
            "mlkem768nistp256-sha256",
            "mlkem1024nistp384-sha384",
            "curve25519-sha256"
        ])
        .await,
        "the client; no OpenSSH release supports these, so OpenSSH clients get a classical one"
    );
}

#[tokio::test]
async fn repeated_names_are_reported_once() {
    let (report, _) = scan(Server::Offers(&[
        "mlkem768x25519-sha256",
        "mlkem768x25519-sha256",
        "curve25519-sha256",
    ]))
    .await;
    assert_eq!(
        report.ssh_kex.unwrap().value,
        ["mlkem768x25519-sha256", "curve25519-sha256"]
    );
}

#[tokio::test]
async fn an_absurd_number_of_names_is_not_an_offer() {
    static MANY: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    let many = MANY.get_or_init(|| {
        (0..300)
            .map(|index| &*Box::leak(format!("kex-{index}").into_boxed_str()))
            .collect()
    });
    let (report, _) = scan(Server::Offers(many)).await;
    assert_eq!(report.recorded_traffic, Protection::Unknown);
}

#[tokio::test]
async fn the_fix_names_openssh_only_when_the_server_says_it_is_openssh() {
    let (report, _) = scan(Server::Offers(CLASSICAL)).await;
    assert!(report
        .fix
        .unwrap()
        .starts_with("Upgrade the SSH server to OpenSSH 9.0 or later"));
}
