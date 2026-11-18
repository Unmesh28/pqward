// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![cfg(unix)]

mod support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use support::{quantumkit, upstream, Proxy};

fn text(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn file(dir: &Path, name: &str) -> String {
    dir.join(name).to_string_lossy().into_owned()
}

/// A directory with an authority made by `pki init`, a server certificate for
/// this machine and a client certificate named `orders-sidecar`.
fn certificates() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "qk-mtls-cli-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let dir_text = dir.to_string_lossy().into_owned();
    let run = |args: &[&str]| {
        let out = quantumkit(args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["pki", "init", "--dir", &dir_text]);
    run(&[
        "pki",
        "issue",
        "--dir",
        &dir_text,
        "--name",
        "localhost",
        "--name",
        "127.0.0.1",
        "--out",
        &file(&dir, "server"),
    ]);
    run(&[
        "pki",
        "issue",
        "--dir",
        &dir_text,
        "--name",
        "orders-sidecar",
        "--client",
        "--out",
        &file(&dir, "sidecar"),
    ]);
    dir
}

/// An inbound proxy that requires client certificates from the authority in `dir`.
fn inbound(dir: &Path) -> Proxy {
    let to = format!("http://{}", upstream());
    Proxy::start(&[
        "--listen",
        "127.0.0.1:0",
        "--admin-listen",
        "127.0.0.1:0",
        "--policy",
        "require",
        "--cert",
        &file(dir, "server.pem"),
        "--key",
        &file(dir, "server.key"),
        "--client-ca",
        &file(dir, "ca.pem"),
        "--to",
        &to,
    ])
}

fn doctor(dir: &Path, proxy: &Proxy, client_ca: &str) -> std::process::Output {
    quantumkit(&[
        "doctor",
        "--listen",
        &proxy.listen,
        "--admin-listen",
        &proxy.admin,
        "--policy",
        "require",
        "--cert",
        &file(dir, "server.pem"),
        "--key",
        &file(dir, "server.key"),
        "--client-ca",
        client_ca,
        "--to",
        "http://127.0.0.1:9",
    ])
}

fn get(addr: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .write_all(b"GET /orders HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response
}

#[test]
fn two_proxies_prove_who_they_are_with_certificates_from_pki() {
    let dir = certificates();
    let mut front = inbound(&dir);
    assert_eq!(front.started["client_certificates"], "required");

    let to = format!("https://{}", front.listen);
    let sidecar = Proxy::start(&[
        "--outbound",
        "--listen",
        "127.0.0.1:0",
        "--admin-listen",
        "127.0.0.1:0",
        "--policy",
        "require",
        "--upstream-ca",
        &file(&dir, "ca.pem"),
        "--upstream-client-cert",
        &file(&dir, "sidecar.pem"),
        "--upstream-client-key",
        &file(&dir, "sidecar.key"),
        "--to",
        &to,
    ]);
    assert_eq!(
        sidecar.started["upstream_leg"],
        "TLS 1.3, X25519MLKEM768, verified"
    );

    let response = get(&sidecar.listen);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("ok\n"), "{response}");

    // The inbound proxy logs who connected, and that it was post-quantum.
    let connection = front.wait_for("connection");
    assert_eq!(connection["client_cert"], "CN=orders-sidecar");
    assert_eq!(connection["group"], "X25519MLKEM768");
    assert_eq!(connection["post_quantum"], true);
}

#[test]
fn a_sidecar_without_a_certificate_gets_502() {
    let dir = certificates();
    let front = inbound(&dir);
    let to = format!("https://{}", front.listen);
    let sidecar = Proxy::start(&[
        "--outbound",
        "--listen",
        "127.0.0.1:0",
        "--admin-listen",
        "127.0.0.1:0",
        "--upstream-ca",
        &file(&dir, "ca.pem"),
        "--to",
        &to,
    ]);
    assert_eq!(
        sidecar.started["upstream_leg"],
        "TLS, the upstream refused this proxy as a client"
    );
    let response = get(&sidecar.listen);
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert!(response.contains("client certificate"), "{response}");
}

#[test]
fn doctor_confirms_that_clients_without_a_certificate_are_turned_away() {
    let dir = certificates();
    let front = inbound(&dir);
    let output = doctor(&dir, &front, &file(&dir, "ca.pem"));
    let out = text(&output);
    assert!(
        out.contains("OK    clients must present a certificate issued by an authority in"),
        "{out}"
    );
    assert!(out.contains("ML-DSA-65"), "{out}");
    assert!(
        out.contains("OK    a connection without a client certificate was turned away"),
        "{out}"
    );
    assert!(
        out.contains("Future-impersonation safety   YES       certificate is ML-DSA-65"),
        "{out}"
    );
    assert!(out.contains("Recorded-traffic protection   YES"), "{out}");
}

#[test]
fn doctor_fails_when_the_running_proxy_does_not_ask_for_certificates() {
    let dir = certificates();
    // Running without --client-ca, while the configuration being checked has it.
    let to = format!("http://{}", upstream());
    let front = Proxy::start(&[
        "--listen",
        "127.0.0.1:0",
        "--admin-listen",
        "127.0.0.1:0",
        "--cert",
        &file(&dir, "server.pem"),
        "--key",
        &file(&dir, "server.key"),
        "--to",
        &to,
    ]);
    let output = doctor(&dir, &front, &file(&dir, "ca.pem"));
    let out = text(&output);
    assert_eq!(output.status.code(), Some(1), "{out}");
    assert!(
        out.contains("FAIL  a connection without a client certificate was not turned away"),
        "{out}"
    );
}

#[test]
fn doctor_warns_about_a_classical_client_authority() {
    let dir = certificates();
    let front = inbound(&dir);
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let classical = file(&dir, "classical-ca.pem");
    std::fs::write(&classical, params.self_signed(&key).unwrap().pem()).unwrap();

    let out = text(&doctor(&dir, &front, &classical));
    assert!(out.contains("ECDSA P-256"), "{out}");
    assert!(
        out.contains("WARN  the client authority uses a classical signature"),
        "{out}"
    );
}

#[test]
fn doctor_fails_on_a_client_authority_file_it_cannot_use() {
    let dir = certificates();
    let front = inbound(&dir);
    let output = doctor(&dir, &front, &file(&dir, "missing.pem"));
    let out = text(&output);
    assert_eq!(output.status.code(), Some(1), "{out}");
    assert!(out.contains("FAIL  client_ca:"), "{out}");
}

#[test]
fn client_ca_and_outbound_cannot_be_combined() {
    let dir = certificates();
    let output = quantumkit(&[
        "proxy",
        "--outbound",
        "--client-ca",
        &file(&dir, "ca.pem"),
        "--to",
        "https://orders.internal",
    ]);
    assert_eq!(output.status.code(), Some(64));
}

#[test]
fn an_upstream_client_certificate_needs_its_key() {
    let dir = certificates();
    let output = quantumkit(&[
        "proxy",
        "--outbound",
        "--upstream-client-cert",
        &file(&dir, "sidecar.pem"),
        "--to",
        "https://orders.internal",
    ]);
    assert_eq!(output.status.code(), Some(64));
}

/// `doctor --outbound` against an inbound proxy that asks for client certificates.
fn doctor_outbound(dir: &Path, front: &Proxy, identity: Option<(&str, &str)>) -> String {
    let to = format!("https://{}", front.listen);
    let ca = file(dir, "ca.pem");
    let mut args = vec![
        "doctor",
        "--outbound",
        "--listen",
        "127.0.0.1:1",
        "--admin-listen",
        "127.0.0.1:1",
        "--upstream-ca",
        &ca,
        "--to",
        &to,
    ];
    let (cert, key);
    if let Some((cert_name, key_name)) = identity {
        cert = file(dir, cert_name);
        key = file(dir, key_name);
        args.extend_from_slice(&[
            "--upstream-client-cert",
            &cert,
            "--upstream-client-key",
            &key,
        ]);
    }
    text(&quantumkit(&args))
}

#[test]
fn doctor_says_when_the_upstream_wants_a_client_certificate_and_there_is_none() {
    let dir = certificates();
    let front = inbound(&dir);
    let out = doctor_outbound(&dir, &front, None);
    assert!(
        out.contains("asks for a client certificate, and none is configured"),
        "{out}"
    );
    assert!(out.contains("--upstream-client-cert"), "{out}");
    // The upstream is trusted. Advice to pin its key would be wrong, and would not help.
    assert!(!out.contains("--upstream-pin"), "{out}");
    assert!(!out.contains("is not trusted"), "{out}");
}

#[test]
fn doctor_says_when_the_upstream_did_not_accept_the_certificate_presented() {
    let dir = certificates();
    let front = inbound(&dir);
    // A certificate from the right authority, but issued for server use.
    let out = doctor_outbound(&dir, &front, Some(("server.pem", "server.key")));
    assert!(
        out.contains("did not accept the client certificate this proxy presented"),
        "{out}"
    );
    assert!(!out.contains("--upstream-pin"), "{out}");
}

#[test]
fn doctor_reports_how_long_the_upstream_client_certificate_has_left() {
    let dir = certificates();
    let front = inbound(&dir);
    let out = doctor_outbound(&dir, &front, Some(("sidecar.pem", "sidecar.key")));
    assert!(out.contains("OK    upstream"), "{out}");
    assert!(out.contains("X25519MLKEM768"), "{out}");
    // 90 days from the moment it was issued: 89 whole days and a bit, or exactly 90.
    assert!(
        out.contains(
            "OK    the client certificate presented to the upstream is valid for 89 more days"
        ) || out.contains("is valid for 90 more days"),
        "{out}"
    );

    let dir_text = dir.to_string_lossy().into_owned();
    let soon = quantumkit(&[
        "pki",
        "issue",
        "--dir",
        &dir_text,
        "--name",
        "orders-sidecar",
        "--client",
        "--days",
        "5",
        "--out",
        &file(&dir, "soon"),
    ]);
    assert_eq!(soon.status.code(), Some(0));
    let out = doctor_outbound(&dir, &front, Some(("soon.pem", "soon.key")));
    assert!(
        out.contains("WARN  the client certificate presented to the upstream expires in 4 days")
            || out.contains("upstream expires in 5 days"),
        "{out}"
    );
}
