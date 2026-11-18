// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![cfg(unix)]

mod support;

use std::net::TcpListener;

use qk_scan::{Offer, ProbeResult};
use serde_json::Value;
use support::{handshake, quantumkit, temp_file, upstream, Proxy};

#[test]
fn proxy_starts_serves_and_stops_cleanly() {
    let upstream = upstream();
    let mut proxy = Proxy::start(&[
        "--dev-cert",
        "--listen",
        "127.0.0.1:0",
        "--admin-listen",
        "127.0.0.1:0",
        "--to",
        &format!("http://{upstream}"),
    ]);

    // A scan by the same binary goes through the proxy to the upstream.
    let scan = quantumkit(&["scan", "--json", "--timeout", "3", &proxy.listen]);
    assert_eq!(
        scan.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let report: Value = serde_json::from_slice(&scan.stdout).unwrap();
    let target = &report["targets"][0];
    assert_eq!(target["recorded_traffic"], "protected");
    assert_eq!(target["pq_group"]["value"]["name"], "X25519MLKEM768");
    assert_eq!(target["server_software"]["value"], "test-upstream");

    let connection = proxy.wait_for("connection");
    assert_eq!(connection["policy"], "prefer");
    assert_eq!(connection["upstream"], "plaintext on loopback");
    assert!(connection["client"]
        .as_str()
        .unwrap()
        .starts_with("127.0.0.1:"));

    assert_eq!(
        quantumkit(&["healthcheck", "--admin", &proxy.admin])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(proxy.stop(), Some(0));
}

#[test]
fn bad_proxy_inputs_exit_64_and_say_why() {
    let cases: [(&[&str], &str); 4] = [
        (&["proxy", "--dev-cert"], "upstream"),
        (&["proxy", "--to", "http://127.0.0.1:1"], "cert"),
        (
            &[
                "proxy",
                "--to",
                "http://127.0.0.1:1",
                "--cert",
                "/no/such/cert.pem",
                "--key",
                "/no/such/key.pem",
            ],
            "cert.pem",
        ),
        (
            &["proxy", "--dev-cert", "--to", "http://127.0.0.1:1/path"],
            "path",
        ),
    ];
    for (args, expected) in cases {
        let output = quantumkit(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(64), "{args:?}: {stderr}");
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }

    let config = temp_file(
        "unknown-key.toml",
        "version = 1\nupstream = \"http://127.0.0.1:1\"\ndev_cert = true\ncolour = 1\n",
    );
    let output = quantumkit(&["proxy", "--config", config.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&output.stderr).contains("colour"));
}

#[test]
fn healthcheck_fails_when_nothing_answers() {
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().to_string()
    };
    let output = quantumkit(&["healthcheck", "--admin", &closed]);
    assert_eq!(output.status.code(), Some(1));
    assert!(!output.stderr.is_empty());
}

#[test]
fn sighup_reloads_and_a_broken_file_changes_nothing() {
    let upstream = upstream();
    let good = |policy: &str| {
        format!(
            "version = 1\nlisten = \"127.0.0.1:0\"\nadmin_listen = \"127.0.0.1:0\"\nupstream = \"http://{upstream}\"\ndev_cert = true\npolicy = \"{policy}\"\n"
        )
    };
    let config = temp_file("reload.toml", &good("prefer"));
    let mut proxy = Proxy::start(&["--config", config.to_str().unwrap()]);
    let target = proxy.target();
    assert!(matches!(
        handshake(&target, Offer::ClassicalOnly),
        ProbeResult::Connected(_)
    ));

    std::fs::write(&config, "this is not a configuration").unwrap();
    proxy.signal("HUP");
    let failed = proxy.wait_for("reload_failed");
    assert!(!failed["reason"].as_str().unwrap().is_empty());
    assert!(matches!(
        handshake(&target, Offer::ClassicalOnly),
        ProbeResult::Connected(_)
    ));

    std::fs::write(&config, good("require")).unwrap();
    proxy.signal("HUP");
    proxy.wait_for("reloaded");
    assert!(matches!(
        handshake(&target, Offer::ClassicalOnly),
        ProbeResult::Rejected { .. }
    ));
    assert!(matches!(
        handshake(&target, Offer::PostQuantumOnly),
        ProbeResult::Connected(_)
    ));
    assert_eq!(proxy.stop(), Some(0));
}
