// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used)]

use std::process::Output;

use assert_cmd::Command;
use qk_testpeer::{spawn, Behavior, Groups, Peer, Spec};

fn addr(peer: &Peer) -> String {
    format!("127.0.0.1:{}", peer.addr.port())
}

/// Run the binary off the async runtime so the in-process peers keep serving.
async fn run(args: Vec<String>) -> Output {
    tokio::task::spawn_blocking(move || {
        Command::cargo_bin("quantumkit")
            .unwrap()
            .args(args)
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn scan(extra: &[&str]) -> Vec<String> {
    ["scan", "--timeout", "2"]
        .iter()
        .chain(extra)
        .map(|s| s.to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn protected_target_exits_0_and_says_yes() {
    let peer = spawn(Spec::default()).await;
    let out = run(scan(&[&addr(&peer)])).await;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("Recorded-traffic protection   YES"));
}

#[tokio::test(flavor = "multi_thread")]
async fn unprotected_target_exits_1() {
    let peer = spawn(Spec {
        groups: Groups::Classical,
        ..Spec::default()
    })
    .await;
    let out = run(scan(&[&addr(&peer)])).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).contains("Recorded-traffic protection   NO"));
    assert!(stdout(&out).contains("Fix"));
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_only_exits_2() {
    let peer = spawn(Spec {
        behavior: Behavior::PlaintextBanner,
        ..Spec::default()
    })
    .await;
    let out = run(scan(&[&addr(&peer)])).await;
    assert_eq!(out.status.code(), Some(2));
    assert!(stdout(&out).contains("No TLS service answered on this port"));
}

#[tokio::test(flavor = "multi_thread")]
async fn json_is_valid_and_versioned() {
    let peer = spawn(Spec::default()).await;
    let out = run(scan(&["--json", &addr(&peer)])).await;
    assert_eq!(out.status.code(), Some(0));
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["targets"][0]["recorded_traffic"], "protected");
    assert_eq!(
        json["targets"][0]["pq_group"]["value"]["name"],
        "X25519MLKEM768"
    );
    assert_eq!(json["targets"][0]["pq_group"]["evidence"], "observed");
    assert_eq!(
        json["targets"][0]["server_software"]["evidence"],
        "inferred"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn file_and_arguments_combine_in_order() {
    let from_file = spawn(Spec::default()).await;
    let from_arg = spawn(Spec::default()).await;
    let list = std::env::temp_dir().join(format!("qk-cli-test-{}.txt", std::process::id()));
    std::fs::write(&list, format!("# staging\n{}\n", addr(&from_file))).unwrap();
    let out = run(scan(&[
        "--json",
        "-f",
        list.to_str().unwrap(),
        &addr(&from_arg),
    ]))
    .await;
    std::fs::remove_file(&list).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["targets"].as_array().unwrap().len(), 2);
    assert_eq!(json["targets"][0]["target"], addr(&from_file));
    assert_eq!(json["targets"][1]["target"], addr(&from_arg));
}

#[test]
fn usage_errors_exit_64() {
    for args in [
        &["scan"][..],
        &["scan", "10.0.0.0/24"],
        &["scan", "http://a.example"],
        &["scan", "-f", "/no/such/file"],
        &["scan", "--timeout", "0", "a.example"],
        &["scan", "--concurrency", "0", "a.example"],
        &["bogus"],
        &[],
    ] {
        let out = Command::cargo_bin("quantumkit")
            .unwrap()
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(64), "args: {args:?}");
        assert!(out.stdout.is_empty(), "args: {args:?}");
        assert!(!out.stderr.is_empty(), "args: {args:?}");
    }
}

#[test]
fn range_error_is_explained() {
    let out = Command::cargo_bin("quantumkit")
        .unwrap()
        .args(["scan", "10.0.0.0/24"])
        .output()
        .unwrap();
    assert!(stderr(&out).contains("looks like an address range"));
}

#[test]
fn bad_line_in_list_file_names_the_line() {
    let list = std::env::temp_dir().join(format!("qk-cli-bad-{}.txt", std::process::id()));
    std::fs::write(&list, "a.example\nhttp://b.example\n").unwrap();
    let out = Command::cargo_bin("quantumkit")
        .unwrap()
        .args(["scan", "-f", list.to_str().unwrap()])
        .output()
        .unwrap();
    std::fs::remove_file(&list).unwrap();
    assert_eq!(out.status.code(), Some(64));
    assert!(stderr(&out).contains("line 2"));
}

#[test]
fn help_and_version_exit_0() {
    for flag in ["--help", "--version"] {
        let out = Command::cargo_bin("quantumkit")
            .unwrap()
            .arg(flag)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{flag}");
        assert!(!out.stdout.is_empty());
    }
}

#[test]
fn flag_upper_bounds_are_usage_errors() {
    for args in [
        &["scan", "--timeout", "301", "a.example"][..],
        &["scan", "--timeout", "18446744073709551615", "a.example"],
        &["scan", "--concurrency", "257", "a.example"],
        &["scan", "--concurrency", "18446744073709551615", "a.example"],
    ] {
        let out = Command::cargo_bin("quantumkit")
            .unwrap()
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(64), "args: {args:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cbom_is_printed_and_does_not_change_the_exit_code() {
    let protected = spawn(Spec::default()).await;
    let classical = spawn(Spec {
        groups: Groups::Classical,
        ..Spec::default()
    })
    .await;
    let out = run(scan(&["--cbom", &addr(&protected), &addr(&classical)])).await;
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let document: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(document["bomFormat"], "CycloneDX");
    assert_eq!(document["specVersion"], "1.6");
    assert!(document["serialNumber"]
        .as_str()
        .unwrap()
        .starts_with("urn:uuid:"));
    let references: Vec<&str> = document["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|component| component["bom-ref"].as_str().unwrap())
        .collect();
    assert!(references.contains(&format!("protocol:{}", addr(&protected)).as_str()));
    assert!(references.contains(&format!("protocol:{}", addr(&classical)).as_str()));
    assert!(references.contains(&"algorithm:key-exchange:X25519MLKEM768"));
}

#[test]
fn cbom_of_an_unreachable_target_is_an_empty_inventory_with_exit_2() {
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().to_string()
    };
    let out = Command::cargo_bin("quantumkit")
        .unwrap()
        .args(["scan", "--timeout", "2", "--cbom", &closed])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let document: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(document["components"].as_array().unwrap().len(), 0);
}

#[test]
fn cbom_and_json_cannot_be_combined() {
    let out = Command::cargo_bin("quantumkit")
        .unwrap()
        .args(["scan", "--cbom", "--json", "a.example"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(64));
}
