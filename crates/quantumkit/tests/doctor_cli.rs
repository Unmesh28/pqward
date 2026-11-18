// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![cfg(unix)]

mod support;

use qk_scan::{probe, Offer, ProbeOptions, ProbeResult};
use qk_testpeer::{spawn, Spec};
use support::{quantumkit, temp_file, upstream, Proxy};

fn text(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn a_healthy_setup_passes_and_shows_the_scan() {
    let upstream = upstream();
    let to = format!("http://{upstream}");
    let proxy = Proxy::start(&[
        "--dev-cert",
        "--listen",
        "127.0.0.1:0",
        "--admin-listen",
        "127.0.0.1:0",
        "--to",
        &to,
    ]);
    let output = quantumkit(&[
        "doctor",
        "--dev-cert",
        "--listen",
        &proxy.listen,
        "--admin-listen",
        &proxy.admin,
        "--to",
        &to,
    ]);
    let out = text(&output);
    assert_eq!(output.status.code(), Some(0), "{out}");
    assert!(
        out.contains("OK    post-quantum key exchange is available"),
        "{out}"
    );
    assert!(out.contains("OK    configuration is valid"), "{out}");
    assert!(out.contains("OK    upstream"), "{out}");
    assert!(out.contains("plaintext on loopback"), "{out}");
    assert!(
        out.contains("OK    the listener gives current clients post-quantum key exchange"),
        "{out}"
    );
    assert!(out.contains("Recorded-traffic protection   YES"), "{out}");
    assert!(out.contains("connections since start"), "{out}");
    assert!(!out.contains("FAIL"), "{out}");
}

#[test]
fn an_expired_certificate_fails() {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2020, 1, 2);
    let cert = params.self_signed(&key).unwrap();
    let cert_path = temp_file("expired-cert.pem", &cert.pem());
    let key_path = temp_file("expired-key.pem", &key.serialize_pem());

    let output = quantumkit(&[
        "doctor",
        "--cert",
        cert_path.to_str().unwrap(),
        "--key",
        key_path.to_str().unwrap(),
        "--listen",
        "127.0.0.1:1",
        "--to",
        "http://127.0.0.1:1",
    ]);
    let out = text(&output);
    assert_eq!(output.status.code(), Some(1), "{out}");
    assert!(out.contains("FAIL  certificate expired"), "{out}");
}

#[test]
fn a_broken_configuration_fails_and_names_the_problem() {
    let output = quantumkit(&["doctor", "--dev-cert"]);
    let out = text(&output);
    assert_eq!(output.status.code(), Some(1), "{out}");
    assert!(out.contains("FAIL  configuration: upstream"), "{out}");
}

#[test]
fn an_untrusted_https_upstream_gets_a_pin_that_then_works() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let peer = runtime.block_on(spawn(Spec::default()));
    let to = format!("https://127.0.0.1:{}", peer.addr.port());

    let output = quantumkit(&[
        "doctor",
        "--dev-cert",
        "--listen",
        "127.0.0.1:1",
        "--to",
        &to,
    ]);
    let out = text(&output);
    assert_eq!(output.status.code(), Some(1), "{out}");
    assert!(out.contains("FAIL  upstream"), "{out}");
    assert!(out.contains("self-signed"), "{out}");
    let pin = out
        .split_whitespace()
        .find(|word| word.starts_with("sha256:"))
        .unwrap_or_else(|| panic!("no pin in:\n{out}"))
        .to_string();
    assert_eq!(pin.len(), 71, "{pin}");

    let output = quantumkit(&[
        "doctor",
        "--dev-cert",
        "--listen",
        "127.0.0.1:1",
        "--to",
        &to,
        "--upstream-pin",
        &pin,
    ]);
    let out = text(&output);
    assert_eq!(output.status.code(), Some(0), "{out}");
    assert!(out.contains("TLS 1.3, X25519MLKEM768, pinned"), "{out}");
    // Nothing is listening on the proxy address: a warning, not a failure.
    assert!(out.contains("WARN  the proxy is not running"), "{out}");
}

#[test]
fn an_unreachable_upstream_fails() {
    let output = quantumkit(&[
        "doctor",
        "--dev-cert",
        "--listen",
        "127.0.0.1:1",
        "--to",
        "http://127.0.0.1:1",
    ]);
    let out = text(&output);
    assert_eq!(output.status.code(), Some(1), "{out}");
    assert!(
        out.contains("FAIL  upstream http://127.0.0.1:1 is not reachable"),
        "{out}"
    );
}

#[test]
fn doctor_does_not_count_its_own_checks_as_classical_clients() {
    let upstream = upstream();
    let to = format!("http://{upstream}");
    let proxy = Proxy::start(&[
        "--dev-cert",
        "--listen",
        "127.0.0.1:0",
        "--admin-listen",
        "127.0.0.1:0",
        "--to",
        &to,
    ]);

    // A hundred clients, all with post-quantum key exchange.
    let target = proxy.target();
    let options = ProbeOptions {
        timeout: std::time::Duration::from_secs(3),
        fetch_server_header: false,
    };
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        for _ in 0..100 {
            let result = probe(&target, Offer::PostQuantumOnly, &options).await;
            assert!(matches!(result, ProbeResult::Connected(_)), "{result:?}");
        }
    });

    let args = [
        "doctor",
        "--dev-cert",
        "--listen",
        &proxy.listen,
        "--admin-listen",
        &proxy.admin,
        "--to",
        &to,
    ];
    // Twice: the first run must not spoil the second.
    for _ in 0..2 {
        let output = quantumkit(&args);
        let out = text(&output);
        assert_eq!(output.status.code(), Some(0), "{out}");
        assert!(out.contains("0 with classical key exchange"), "{out}");
        assert!(
            out.contains("`require` would have turned nobody away so far"),
            "{out}"
        );
        assert!(!out.contains("would turn away"), "{out}");
    }
}
