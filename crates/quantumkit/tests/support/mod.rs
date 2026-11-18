//! Helpers for tests that run the `quantumkit` binary as a subprocess.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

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
pub fn upstream() -> SocketAddr {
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
pub struct Proxy {
    child: Child,
    events: Receiver<Value>,
    pub listen: String,
    pub admin: String,
    /// The `started` event.
    pub started: Value,
}

impl Proxy {
    pub fn start(args: &[&str]) -> Proxy {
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
            started: Value::Null,
        };
        let started = proxy.wait_for("started");
        proxy.listen = started["listen"].as_str().unwrap().to_string();
        proxy.admin = started["admin"].as_str().unwrap().to_string();
        proxy.started = started;
        proxy
    }

    /// The next event of the given kind, or a panic after ten seconds.
    pub fn wait_for(&mut self, kind: &str) -> Value {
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

    pub fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args([&format!("-{name}"), &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
    }

    pub fn stop(mut self) -> Option<i32> {
        self.signal("TERM");
        self.child.wait().unwrap().code()
    }

    pub fn target(&self) -> Target {
        Target::parse(&self.listen).unwrap()
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn quantumkit(args: &[&str]) -> std::process::Output {
    Command::cargo_bin("quantumkit")
        .unwrap()
        .args(args)
        .output()
        .unwrap()
}

pub fn handshake(target: &Target, offer: Offer) -> ProbeResult {
    let options = ProbeOptions {
        timeout: Duration::from_secs(3),
        fetch_server_header: false,
    };
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(probe(target, offer, &options))
}

pub fn temp_file(name: &str, contents: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("qk-cli-{}-{name}", std::process::id()));
    std::fs::write(&path, contents).unwrap();
    path
}
