// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![cfg(unix)]

mod support;

use std::io::{Read, Write};
use std::net::TcpStream;

use qk_proxy::spki_pin;
use qk_testpeer::{spawn, Groups, Peer, Spec};
use support::{quantumkit, Proxy};

fn text(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// An HTTPS service to reach, kept alive by the returned runtime.
fn remote(groups: Groups) -> (tokio::runtime::Runtime, Peer, String, String) {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let peer = runtime.block_on(spawn(Spec {
        groups,
        ..Spec::default()
    }));
    let url = format!("https://127.0.0.1:{}", peer.addr.port());
    let pin = spki_pin(&peer.cert_der).unwrap();
    (runtime, peer, url, pin)
}

#[test]
fn an_application_reaches_a_remote_service_through_the_outbound_proxy() {
    let (_runtime, _peer, url, pin) = remote(Groups::Both);
    let mut proxy = Proxy::start(&[
        "--outbound",
        "--listen",
        "127.0.0.1:0",
        "--admin-listen",
        "127.0.0.1:0",
        "--to",
        &url,
        "--upstream-pin",
        &pin,
    ]);

    let mut stream = TcpStream::connect(&proxy.listen).unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    let connection = proxy.wait_for("upstream_connection");
    assert_eq!(connection["group"], "X25519MLKEM768");
    assert_eq!(connection["post_quantum"], true);
    assert_eq!(connection["policy"], "prefer");
    assert_eq!(proxy.stop(), Some(0));
}

#[test]
fn the_started_event_names_the_mode() {
    let (_runtime, _peer, url, pin) = remote(Groups::Both);
    let args = [
        "proxy",
        "--outbound",
        "--listen",
        "127.0.0.1:0",
        "--admin-listen",
        "127.0.0.1:0",
        "--to",
        &url,
        "--upstream-pin",
        &pin,
    ];
    let mut child = assert_cmd::cargo::CommandCargoExt::cargo_bin("quantumkit")
        .map(|mut command: std::process::Command| {
            command
                .args(args)
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        })
        .unwrap();
    let mut line = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(child.stdout.take().unwrap()),
        &mut line,
    )
    .unwrap();
    let _ = child.kill();
    let _ = child.wait();
    let started: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(started["event"], "started");
    assert_eq!(started["mode"], "outbound");
    assert_eq!(started["upstream_leg"], "TLS 1.3, X25519MLKEM768, pinned");
}

#[test]
fn outbound_mode_refuses_a_certificate_and_a_public_listener() {
    for (args, expected) in [
        (
            &[
                "proxy",
                "--outbound",
                "--dev-cert",
                "--to",
                "https://api.example",
            ][..],
            "certificate",
        ),
        (
            &[
                "proxy",
                "--outbound",
                "--listen",
                "0.0.0.0:8080",
                "--to",
                "https://api.example",
            ],
            "loopback",
        ),
        (
            &["proxy", "--outbound", "--to", "http://api.example"],
            "https://",
        ),
    ] {
        let output = quantumkit(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(64), "{args:?}: {stderr}");
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
    }
}

#[test]
fn doctor_reports_the_outbound_leg() {
    let (_runtime, _peer, url, pin) = remote(Groups::Both);
    let output = quantumkit(&[
        "doctor",
        "--outbound",
        "--listen",
        "127.0.0.1:1",
        "--to",
        &url,
        "--upstream-pin",
        &pin,
    ]);
    let out = text(&output);
    assert_eq!(output.status.code(), Some(0), "{out}");
    assert!(out.contains("mode `outbound`"), "{out}");
    assert!(out.contains("TLS 1.3, X25519MLKEM768, pinned"), "{out}");
    assert!(out.contains("WARN  the proxy is not running"), "{out}");
    assert!(!out.contains("certificate and private key"), "{out}");
}

#[test]
fn doctor_fails_when_require_cannot_be_met_by_the_remote_service() {
    let (_runtime, _peer, url, pin) = remote(Groups::Classical);
    let output = quantumkit(&[
        "doctor",
        "--outbound",
        "--policy",
        "require",
        "--listen",
        "127.0.0.1:1",
        "--to",
        &url,
        "--upstream-pin",
        &pin,
    ]);
    let out = text(&output);
    assert_eq!(output.status.code(), Some(1), "{out}");
    assert!(
        out.contains("does not offer post-quantum key exchange"),
        "{out}"
    );

    // The same service is fine under `prefer`, and is reported as classical.
    let output = quantumkit(&[
        "doctor",
        "--outbound",
        "--listen",
        "127.0.0.1:1",
        "--to",
        &url,
        "--upstream-pin",
        &pin,
    ]);
    let out = text(&output);
    assert_eq!(output.status.code(), Some(0), "{out}");
    assert!(out.contains("TLS 1.3, X25519, pinned"), "{out}");
    assert!(
        out.contains("WARN  the upstream connection uses classical key exchange"),
        "{out}"
    );
}
