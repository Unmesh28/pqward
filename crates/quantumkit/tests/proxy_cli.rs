// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use assert_cmd::cargo::CommandCargoExt;
use qk_scan::{probe, Offer, ProbeOptions, ProbeResult, Target};
use serde_json::Value;

/// A minimal plain HTTP upstream that names itself in the `Server` header.
fn upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut buffer = [0u8; 4096];
                let _ = stream.read(&mut buffer);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nServer: test-upstream\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n",
                );
            });
        }
    });
    addr
}

/// A running `quantumkit proxy` and its JSON log events.
struct Proxy {
    child: Child,
    events: Receiver<Value>,
    listen: String,
    admin: String,
}

impl Proxy {
    fn start(args: &[&str]) -> Proxy {
        let mut child = Command::cargo_bin("quantumkit")
            .unwrap()
            .arg("proxy")
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (sender, events) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Ok(event) = serde_json::from_str::<Value>(&line) {
                    let _ = sender.send(event);
                }
            }
        });
        let mut proxy = Proxy {
            child,
            events,
            listen: String::new(),
            admin: String::new(),
        };
        let started = proxy.wait_for("started");
        proxy.listen = started["listen"].as_str().unwrap().to_string();
        proxy.admin = started["admin"].as_str().unwrap().to_string();
        proxy
    }

    /// The next event of the given kind, or a panic after ten seconds.
    fn wait_for(&mut self, kind: &str) -> Value {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            match self.events.recv_timeout(left) {
                Ok(event) if event["event"] == kind => return event,
                Ok(_) => {}
                Err(_) => panic!("no `{kind}` event within ten seconds"),
            }
        }
    }

    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args([&format!("-{name}"), &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
    }

    fn stop(mut self) -> Option<i32> {
        self.signal("TERM");
        self.child.wait().unwrap().code()
    }

    fn target(&self) -> Target {
        Target::parse(&self.listen).unwrap()
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn quantumkit(args: &[&str]) -> std::process::Output {
    Command::cargo_bin("quantumkit")
        .unwrap()
        .args(args)
        .output()
        .unwrap()
}

fn handshake(target: &Target, offer: Offer) -> ProbeResult {
    let options = ProbeOptions {
        timeout: Duration::from_secs(3),
        fetch_server_header: false,
    };
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(probe(target, offer, &options))
}

fn temp_file(name: &str, contents: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("qk-cli-{}-{name}", std::process::id()));
    std::fs::write(&path, contents).unwrap();
    path
}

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
