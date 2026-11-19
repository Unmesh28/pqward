// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use assert_cmd::cargo::CommandCargoExt;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use x509_parser::prelude::{FromDer, X509Certificate};

/// A fresh empty directory for one test.
fn workdir() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "pqward-pki-cli-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(args: &[&str]) -> Output {
    Command::cargo_bin("pqward")
        .unwrap()
        .args(args)
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn path(dir: &Path, name: &str) -> String {
    dir.join(name).to_string_lossy().into_owned()
}

/// A directory holding a new authority.
fn authority() -> PathBuf {
    let dir = workdir();
    let out = run(&["pki", "init", "--dir", &dir.to_string_lossy()]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    dir
}

/// Issue a certificate into `dir` under the file prefix `out`.
fn issue(dir: &Path, out: &str, extra: &[&str]) -> Output {
    let dir_text = dir.to_string_lossy().into_owned();
    let prefix = path(dir, out);
    let mut args = vec!["pki", "issue", "--dir", &dir_text, "--out", &prefix];
    args.extend_from_slice(extra);
    run(&args)
}

fn issued(dir: &Path, out: &str, extra: &[&str]) {
    let result = issue(dir, out, extra);
    assert_eq!(result.status.code(), Some(0), "{}", text(&result.stderr));
}

fn certs(file: &Path) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_file_iter(file)
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn key(file: &Path) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_file(file).unwrap()
}

fn roots(dir: &Path) -> Arc<RootCertStore> {
    let mut store = RootCertStore::empty();
    for cert in certs(&dir.join("ca.pem")) {
        store.add(cert).unwrap();
    }
    Arc::new(store)
}

/// A server presenting `<prefix>.pem`, asking for a client certificate from the
/// authority when `client_auth` is set.
fn server(dir: &Path, prefix: &str, client_auth: bool) -> ServerConfig {
    let builder = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap();
    let builder = if client_auth {
        let verifier =
            WebPkiClientVerifier::builder_with_provider(roots(dir), Arc::new(default_provider()))
                .build()
                .unwrap();
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    builder
        .with_single_cert(
            certs(&dir.join(format!("{prefix}.pem"))),
            key(&dir.join(format!("{prefix}.key"))),
        )
        .unwrap()
}

/// A client trusting the authority, presenting `<prefix>.pem` if given.
fn client(dir: &Path, prefix: Option<&str>) -> ClientConfig {
    let builder = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots(dir));
    match prefix {
        Some(prefix) => builder
            .with_client_auth_cert(
                certs(&dir.join(format!("{prefix}.pem"))),
                key(&dir.join(format!("{prefix}.key"))),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    }
}

/// Run a whole TLS handshake in memory. `Err` is the first failure on either side.
fn handshake(client: ClientConfig, server: ServerConfig, name: &str) -> Result<(), String> {
    let name = ServerName::try_from(name.to_string()).unwrap();
    let mut client = ClientConnection::new(Arc::new(client), name).map_err(|e| e.to_string())?;
    let mut server = ServerConnection::new(Arc::new(server)).map_err(|e| e.to_string())?;
    for _ in 0..20 {
        if !client.wants_write() && !server.wants_write() {
            break;
        }
        let mut wire = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut wire).unwrap();
        }
        if !wire.is_empty() {
            let mut input = &wire[..];
            while !input.is_empty() {
                server.read_tls(&mut input).unwrap();
            }
            server
                .process_new_packets()
                .map_err(|e| format!("server: {e}"))?;
        }
        let mut wire = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut wire).unwrap();
        }
        if !wire.is_empty() {
            let mut input = &wire[..];
            while !input.is_empty() {
                client.read_tls(&mut input).unwrap();
            }
            client
                .process_new_packets()
                .map_err(|e| format!("client: {e}"))?;
        }
    }
    if client.is_handshaking() || server.is_handshaking() {
        return Err("the handshake did not finish".to_string());
    }
    Ok(())
}

fn der(file: &Path) -> Vec<u8> {
    certs(file).remove(0).to_vec()
}

#[cfg(unix)]
fn mode(file: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(file).unwrap().permissions().mode() & 0o777
}

fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

const DAY: i64 = 86_400;

#[test]
fn init_makes_a_post_quantum_authority_that_can_only_sign_end_certificates() {
    let dir = authority();
    let ca = der(&dir.join("ca.pem"));

    let info = pqward_scan::inspect(&ca).unwrap();
    assert_eq!(info.key_algorithm, "ML-DSA-65");
    assert_eq!(info.signature_algorithm, "ML-DSA-65");
    assert!(info.post_quantum);

    let (_, cert) = X509Certificate::from_der(&ca).unwrap();
    let constraints = cert.basic_constraints().unwrap().unwrap().value;
    assert!(constraints.ca);
    assert_eq!(constraints.path_len_constraint, Some(0));
    let lifetime = cert.validity().not_after.timestamp() - now();
    assert!(
        (3649 * DAY..=3653 * DAY).contains(&lifetime),
        "about ten years, got {} days",
        lifetime / DAY
    );
    assert!(cert.validity().not_before.timestamp() <= now());
    assert!(cert
        .subject()
        .to_string()
        .contains("pqward private authority"));
}

#[test]
fn init_takes_a_name_for_the_authority() {
    let dir = workdir();
    let out = run(&[
        "pki",
        "init",
        "--dir",
        &dir.to_string_lossy(),
        "--name",
        "Example Corp internal",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let ca = der(&dir.join("ca.pem"));
    let (_, cert) = X509Certificate::from_der(&ca).unwrap();
    assert!(cert.subject().to_string().contains("Example Corp internal"));
}

#[test]
fn init_creates_the_directory_and_says_what_it_made() {
    let dir = workdir().join("nested").join("pki");
    let out = run(&["pki", "init", "--dir", &dir.to_string_lossy()]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let said = text(&out.stdout);
    assert!(said.contains("ca.pem"), "{said}");
    assert!(said.contains("ca.key"), "{said}");
    assert!(said.contains("ML-DSA-65"), "{said}");
    assert!(dir.join("ca.pem").exists());
}

#[test]
fn init_never_overwrites_an_authority() {
    let dir = authority();
    let before = std::fs::read(dir.join("ca.key")).unwrap();
    let cert_before = std::fs::read(dir.join("ca.pem")).unwrap();

    let out = run(&["pki", "init", "--dir", &dir.to_string_lossy()]);
    assert_eq!(out.status.code(), Some(64));
    assert!(
        text(&out.stderr).contains("already exists"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(std::fs::read(dir.join("ca.key")).unwrap(), before);
    assert_eq!(std::fs::read(dir.join("ca.pem")).unwrap(), cert_before);
}

#[test]
fn init_leaves_nothing_behind_when_only_the_certificate_is_in_the_way() {
    let dir = workdir();
    std::fs::write(dir.join("ca.pem"), "something else").unwrap();
    let out = run(&["pki", "init", "--dir", &dir.to_string_lossy()]);
    assert_eq!(out.status.code(), Some(64));
    assert!(!dir.join("ca.key").exists(), "half an authority was left");
    assert_eq!(
        std::fs::read_to_string(dir.join("ca.pem")).unwrap(),
        "something else"
    );
}

#[cfg(unix)]
#[test]
fn private_keys_are_readable_by_the_owner_only() {
    let dir = authority();
    issued(&dir, "server", &["--name", "app.internal"]);
    assert_eq!(mode(&dir.join("ca.key")), 0o600);
    assert_eq!(mode(&dir.join("server.key")), 0o600);
}

#[test]
fn an_issued_certificate_is_post_quantum_and_lasts_ninety_days() {
    let dir = authority();
    issued(&dir, "server", &["--name", "app.internal"]);
    let leaf = der(&dir.join("server.pem"));

    let info = pqward_scan::inspect(&leaf).unwrap();
    assert_eq!(info.key_algorithm, "ML-DSA-65");
    assert_eq!(info.signature_algorithm, "ML-DSA-65");

    let (_, cert) = X509Certificate::from_der(&leaf).unwrap();
    assert!(!cert.is_ca());
    let lifetime = cert.validity().not_after.timestamp() - now();
    assert!(
        (89 * DAY..=90 * DAY).contains(&lifetime),
        "about 90 days, got {} seconds",
        lifetime
    );
}

#[test]
fn days_sets_the_lifetime() {
    let dir = authority();
    issued(&dir, "short", &["--name", "app.internal", "--days", "7"]);
    let leaf = der(&dir.join("short.pem"));
    let (_, cert) = X509Certificate::from_der(&leaf).unwrap();
    let lifetime = cert.validity().not_after.timestamp() - now();
    assert!((6 * DAY..=7 * DAY).contains(&lifetime), "{lifetime}");
}

#[test]
fn days_outside_one_to_825_is_a_usage_error() {
    let dir = authority();
    for days in ["0", "826", "900", "-1", "many"] {
        let out = issue(&dir, "bad", &["--name", "app.internal", "--days", days]);
        assert_eq!(out.status.code(), Some(64), "--days {days}");
        assert!(!dir.join("bad.pem").exists());
        assert!(!dir.join("bad.key").exists());
    }
}

#[test]
fn a_server_using_the_certificate_is_trusted_for_the_issued_names_only() {
    let dir = authority();
    issued(
        &dir,
        "server",
        &["--name", "app.internal", "--name", "10.0.0.5"],
    );

    handshake(
        client(&dir, None),
        server(&dir, "server", false),
        "app.internal",
    )
    .unwrap();
    handshake(
        client(&dir, None),
        server(&dir, "server", false),
        "10.0.0.5",
    )
    .unwrap();
    let other = handshake(
        client(&dir, None),
        server(&dir, "server", false),
        "other.internal",
    );
    assert!(other.is_err(), "trusted for a name it was not issued for");
}

#[test]
fn a_certificate_from_another_authority_is_not_trusted() {
    let ours = authority();
    let theirs = authority();
    issued(&theirs, "server", &["--name", "app.internal"]);
    std::fs::copy(theirs.join("server.pem"), ours.join("server.pem")).unwrap();
    std::fs::copy(theirs.join("server.key"), ours.join("server.key")).unwrap();

    let result = handshake(
        client(&ours, None),
        server(&ours, "server", false),
        "app.internal",
    );
    assert!(result.is_err());
}

#[test]
fn a_client_certificate_is_accepted_by_a_server_that_asks_for_one() {
    let dir = authority();
    issued(&dir, "server", &["--name", "app.internal"]);
    issued(&dir, "billing", &["--name", "billing", "--client"]);

    handshake(
        client(&dir, Some("billing")),
        server(&dir, "server", true),
        "app.internal",
    )
    .unwrap();
}

#[test]
fn a_server_certificate_is_refused_as_a_client_certificate() {
    let dir = authority();
    issued(&dir, "server", &["--name", "app.internal"]);
    issued(&dir, "other", &["--name", "other.internal"]);

    let result = handshake(
        client(&dir, Some("other")),
        server(&dir, "server", true),
        "app.internal",
    );
    assert!(result.unwrap_err().starts_with("server:"));
}

#[test]
fn a_client_certificate_is_refused_as_a_server_certificate() {
    let dir = authority();
    issued(&dir, "billing", &["--name", "billing.internal", "--client"]);

    let result = handshake(
        client(&dir, None),
        server(&dir, "billing", false),
        "billing.internal",
    );
    assert!(result.unwrap_err().starts_with("client:"));
}

#[test]
fn server_and_client_together_makes_a_certificate_for_both_uses() {
    let dir = authority();
    issued(
        &dir,
        "node",
        &["--name", "node.internal", "--server", "--client"],
    );

    handshake(
        client(&dir, Some("node")),
        server(&dir, "node", true),
        "node.internal",
    )
    .unwrap();
}

#[test]
fn issue_never_overwrites_and_the_first_certificate_still_works() {
    let dir = authority();
    issued(&dir, "server", &["--name", "app.internal"]);
    let cert_before = std::fs::read(dir.join("server.pem")).unwrap();
    let key_before = std::fs::read(dir.join("server.key")).unwrap();

    let again = issue(&dir, "server", &["--name", "app.internal"]);
    assert_eq!(again.status.code(), Some(64));
    assert!(
        text(&again.stderr).contains("already exists"),
        "{}",
        text(&again.stderr)
    );
    assert_eq!(std::fs::read(dir.join("server.pem")).unwrap(), cert_before);
    assert_eq!(std::fs::read(dir.join("server.key")).unwrap(), key_before);
    handshake(
        client(&dir, None),
        server(&dir, "server", false),
        "app.internal",
    )
    .unwrap();
}

#[test]
fn issue_leaves_nothing_behind_when_only_the_certificate_is_in_the_way() {
    let dir = authority();
    std::fs::write(dir.join("server.pem"), "something else").unwrap();
    let out = issue(&dir, "server", &["--name", "app.internal"]);
    assert_eq!(out.status.code(), Some(64));
    assert!(!dir.join("server.key").exists(), "a stray key was left");
}

#[test]
fn issue_without_an_authority_says_how_to_make_one() {
    let dir = workdir();
    let out = issue(&dir, "server", &["--name", "app.internal"]);
    assert_eq!(out.status.code(), Some(64));
    let said = text(&out.stderr);
    assert!(said.contains("pki init"), "{said}");
    assert!(!dir.join("server.pem").exists());
}

#[test]
fn issue_refuses_a_key_that_does_not_belong_to_the_authority() {
    let dir = authority();
    let other = authority();
    std::fs::copy(other.join("ca.key"), dir.join("ca.key")).unwrap();

    let out = issue(&dir, "server", &["--name", "app.internal"]);
    assert_eq!(out.status.code(), Some(64));
    let said = text(&out.stderr);
    assert!(said.contains("does not belong"), "{said}");
    assert!(!dir.join("server.pem").exists());
}

#[test]
fn issue_refuses_an_authority_file_that_is_not_a_certificate_authority() {
    let dir = authority();
    issued(&dir, "leaf", &["--name", "app.internal"]);
    // An ordinary certificate and its key, put where the authority should be.
    let fake = workdir();
    std::fs::copy(dir.join("leaf.pem"), fake.join("ca.pem")).unwrap();
    std::fs::copy(dir.join("leaf.key"), fake.join("ca.key")).unwrap();

    let out = issue(&fake, "server", &["--name", "app.internal"]);
    assert_eq!(out.status.code(), Some(64));
    let said = text(&out.stderr);
    assert!(said.contains("not a certificate authority"), "{said}");
}

#[test]
fn issue_refuses_garbage_where_the_authority_should_be() {
    let dir = workdir();
    std::fs::write(dir.join("ca.pem"), "not a certificate").unwrap();
    std::fs::write(dir.join("ca.key"), "not a key").unwrap();
    let out = issue(&dir, "server", &["--name", "app.internal"]);
    assert_eq!(out.status.code(), Some(64));
    assert!(!text(&out.stderr).is_empty());
}

#[test]
fn issue_needs_a_name_it_can_put_in_a_certificate() {
    let dir = authority();
    let none = issue(&dir, "server", &[]);
    assert_eq!(none.status.code(), Some(64));

    let long = "a".repeat(64);
    let too_long = format!("{}.internal", "abcdefghij.".repeat(25));
    for name in [
        "",
        "has space",
        "under_score",
        "-leading.internal",
        "trailing-.internal",
        "double..dot",
        "a.*.internal",
        "*",
        "ünicode.internal",
        long.as_str(),
        too_long.as_str(),
    ] {
        let out = issue(&dir, "server", &["--name", name]);
        assert_eq!(out.status.code(), Some(64), "name {name:?}");
        assert!(!dir.join("server.pem").exists(), "name {name:?}");
        assert!(!dir.join("server.key").exists(), "name {name:?}");
    }
}

#[test]
fn a_wildcard_name_covers_one_level() {
    let dir = authority();
    issued(&dir, "wild", &["--name", "*.apps.internal"]);
    handshake(
        client(&dir, None),
        server(&dir, "wild", false),
        "billing.apps.internal",
    )
    .unwrap();
    assert!(handshake(
        client(&dir, None),
        server(&dir, "wild", false),
        "apps.internal"
    )
    .is_err());
}

#[test]
fn the_private_key_is_never_printed() {
    let dir = workdir();
    let out = run(&["pki", "init", "--dir", &dir.to_string_lossy()]);
    let printed = format!("{}{}", text(&out.stdout), text(&out.stderr));
    assert!(!printed.contains("PRIVATE KEY"), "{printed}");
    let result = issue(&dir, "server", &["--name", "app.internal"]);
    let printed = format!("{}{}", text(&result.stdout), text(&result.stderr));
    assert!(!printed.contains("PRIVATE KEY"), "{printed}");
}

/// An independent implementation agrees the chain is valid. Needs an OpenSSL with
/// ML-DSA (3.5 or later) on the PATH; run by `tests/sdk/run.sh`.
#[test]
#[ignore = "needs OpenSSL 3.5 or later"]
fn openssl_verifies_an_issued_certificate_against_the_authority() {
    let dir = authority();
    issued(&dir, "server", &["--name", "app.internal"]);
    issued(&dir, "billing", &["--name", "billing", "--client"]);

    for (purpose, file) in [("sslserver", "server.pem"), ("sslclient", "billing.pem")] {
        let out = Command::new("openssl")
            .args(["verify", "-purpose", purpose, "-CAfile"])
            .arg(dir.join("ca.pem"))
            .arg(dir.join(file))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}{}",
            text(&out.stdout),
            text(&out.stderr)
        );
    }
    // And the wrong purpose is refused.
    let out = Command::new("openssl")
        .args(["verify", "-purpose", "sslserver", "-CAfile"])
        .arg(dir.join("ca.pem"))
        .arg(dir.join("billing.pem"))
        .output()
        .unwrap();
    assert!(!out.status.success());

    let out = Command::new("openssl")
        .args(["pkey", "-noout", "-in"])
        .arg(dir.join("server.key"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
}
