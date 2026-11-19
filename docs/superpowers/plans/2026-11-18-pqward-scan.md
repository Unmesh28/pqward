# pqward Spike + Scan (v0.1a) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship `pqward scan`, which tells a non-expert whether each named TLS endpoint is protected against recorded-traffic decryption, with observed evidence and a fix.

**Architecture:** A Rust workspace. `pqward-core` holds plain report types; `pqward-scan` performs up to three TLS handshakes per target with rustls and grades the outcomes in a pure function; `pqward` is the CLI. A dev-only `pqward-testpeer` crate provides in-process TLS servers with controllable behaviour so every grading path is tested without the network.

**Tech Stack:** Rust (stable, pinned), rustls 0.23.46+ with the aws-lc-rs provider, tokio, tokio-rustls, x509-parser, webpki-roots, clap, serde/serde_json, thiserror; rcgen for tests; Docker for static builds and interop peers.

**Spec:** `docs/superpowers/specs/2026-11-18-pqward-design.md`

**Scope:** Spec roadmap rows "Spike" and "v0.1a". The proxy, `doctor`, release signing and the published Docker image (v0.1b) get their own plan after the spike gate in Task 3, because the spike can change the stack.

## Global Constraints

- rustls `>= 0.23.46`, built with `default-features = false`; the only crypto backend is aws-lc-rs. `ring`, `ml-kem`, `ml-dsa`, `oqs`, `oqs-sys`, `openssl`, `openssl-sys` must not appear in `Cargo.lock`.
- Post-quantum groups offered, in this order: `X25519MLKEM768`, `SECP256R1MLKEM768`, `MLKEM1024`, `MLKEM768` (all from `rustls::crypto::aws_lc_rs::kx_group`). Spec delta: rustls 0.23.46 has no SecP384r1MLKEM1024, so it is classified when seen but cannot be offered.
- Classical groups offered: `X25519`, `SECP256R1`, `SECP384R1`.
- Targets are host names or `host:port`; address ranges are rejected. Default port 443.
- Certificate verification is never skipped silently: the recording verifier exists only in `crates/pqward-scan/src/verifier.rs`, is `pub(crate)`, and that file is the only place `.dangerous()` is called.
- Every reported fact carries `observed` or `inferred`. Server software is always `inferred`.
- Exit codes: 0 all protected; 1 any not protected; 2 none unprotected but at least one unknown; 64 usage or input error.
- The words "quantum-safe" and "quantum safe" never appear in output.
- No `unsafe`; no `unwrap`/`expect` outside tests. Every network operation has a timeout.
- JSON output carries `schema_version: 1`.
- No colour codes in output.
- Licence Apache-2.0. `Cargo.lock` is committed.
- Spec delta: fix text cannot recommend `pqward proxy` because it does not exist until v0.1b; it names Caddy 2.10+ instead. The v0.1b plan changes that string.

## Review Focus

1. A user pastes a full URL (`https://shop.example.com/login`) instead of a host name: it scans `shop.example.com:443`. Test in Task 4.
2. The target port is not TLS at all (port 80, SMTP on 25): the target is reported "could not be assessed" with "No TLS service answered on this port", not a crash or a "not protected". Test in Task 5.
3. The target is TLS but not HTTP (database, SMTPS): the server-software lookup gives up quietly and the rest of the report is intact. Test in Task 7.
4. A host name resolves to several addresses and the first is dead: the next address is tried. Test in Task 5.
5. One target in a list hangs: the others still finish, results stay in input order, and the hung one is "could not be assessed". Test in Task 9.

---

## File Structure

```text
Cargo.toml                         workspace, shared deps, lints
rust-toolchain.toml  clippy.toml  deny.toml  .gitignore  LICENSE  README.md
crates/pqward-core/src/lib.rs          re-exports
crates/pqward-core/src/group.rs        Group, GroupClass, TlsVersion
crates/pqward-core/src/cert.rs         CertInfo
crates/pqward-core/src/report.rs       Finding, Protection, TargetReport, ScanReport, exit_code
crates/pqward-testpeer/src/lib.rs      in-process TLS peers for tests (publish = false)
crates/pqward-scan/src/lib.rs          re-exports
crates/pqward-scan/src/target.rs       Target parsing
crates/pqward-scan/src/verifier.rs     RecordingVerifier, client_config (only .dangerous() call)
crates/pqward-scan/src/probe.rs        one handshake -> ProbeResult
crates/pqward-scan/src/cert.rs         DER -> CertInfo
crates/pqward-scan/src/http.rs         Server-header lookup
crates/pqward-scan/src/fix.rs          fix text
crates/pqward-scan/src/assess.rs       three ProbeResults -> TargetReport
crates/pqward-scan/src/scan.rs         scan_target, scan_targets
crates/pqward/src/main.rs      clap CLI, exit codes
crates/pqward/src/render.rs    human text output
deploy/docker/Dockerfile           static musl build
tests/interop/                     compose file, peer configs, run.sh
.github/workflows/ci.yml
```

---

### Task 1: Toolchain, workspace and group classification

**Files:**
- Create: `Cargo.toml`, `rust-toolchain.toml`, `clippy.toml`, `.gitignore`, `LICENSE`, `crates/pqward-core/Cargo.toml`, `crates/pqward-core/src/lib.rs`, `crates/pqward-core/src/group.rs`

**Interfaces:**
- Produces:
  - `pqward_core::GroupClass { PostQuantumHybrid, PostQuantumPure, Classical, Unknown }` (serde `snake_case`)
  - `pqward_core::Group { pub name: String, pub iana_id: u16, pub class: GroupClass }`
  - `Group::from_iana(id: u16) -> Group`, `Group::is_post_quantum(&self) -> bool`
  - `pqward_core::TlsVersion { Tls12, Tls13 }`, serialized and displayed as `"1.2"` / `"1.3"`

- [ ] **Step 1: Install the toolchain** (this machine has Homebrew, a C compiler and a running Docker with `linux/amd64` and `linux/arm64` builders, but no Rust or cmake)

Run: `brew install rustup cmake && rustup default stable && cargo --version`
Expected: a `cargo 1.x` version line. If `cargo` is not found, add `$(brew --prefix rustup)/bin` to `PATH` and rerun.

- [ ] **Step 2: Create the branch and workspace**

`git checkout -b scan-v0.1a`. Workspace `Cargo.toml` with `resolver = "2"`, `members = ["crates/*"]`, `[workspace.package]` (`edition = "2021"`, `license = "Apache-2.0"`), and:

```toml
[workspace.lints.rust]
unsafe_code = "forbid"
[workspace.lints.clippy]
unwrap_used = "deny"
expect_used = "deny"
```

`clippy.toml`: `allow-unwrap-in-tests = true`, `allow-expect-in-tests = true`. `rust-toolchain.toml` pins `channel` to the exact version Step 1 printed, with `components = ["rustfmt", "clippy"]`. `.gitignore`: `target/`, `tests/interop/certs/`. `LICENSE`: Apache-2.0 text. Every crate sets `[lints] workspace = true`.

- [ ] **Step 3: Write the failing tests** in `crates/pqward-core/src/group.rs`

```rust
#[test] fn classifies_standard_groups() {
    for (id, name, class) in [
        (0x11EC, "X25519MLKEM768", GroupClass::PostQuantumHybrid),
        (0x11EB, "SecP256r1MLKEM768", GroupClass::PostQuantumHybrid),
        (0x11ED, "SecP384r1MLKEM1024", GroupClass::PostQuantumHybrid),
        (0x0200, "MLKEM512", GroupClass::PostQuantumPure),
        (0x0201, "MLKEM768", GroupClass::PostQuantumPure),
        (0x0202, "MLKEM1024", GroupClass::PostQuantumPure),
        (0x001D, "X25519", GroupClass::Classical),
        (0x0017, "secp256r1", GroupClass::Classical),
        (0x0018, "secp384r1", GroupClass::Classical),
        (0x0019, "secp521r1", GroupClass::Classical),
        (0x001E, "X448", GroupClass::Classical),
        (0x0100, "ffdhe2048", GroupClass::Classical),
    ] {
        let g = Group::from_iana(id);
        assert_eq!((g.name.as_str(), g.class), (name, class));
    }
}
#[test] fn unknown_group_is_named_by_id_and_not_post_quantum() {
    let g = Group::from_iana(0x6399);
    assert_eq!(g.name, "unknown (0x6399)");
    assert_eq!(g.class, GroupClass::Unknown);
    assert!(!g.is_post_quantum());
}
#[test] fn tls_version_serializes_as_dotted_string() {
    assert_eq!(serde_json::to_string(&TlsVersion::Tls13).unwrap(), "\"1.3\"");
    assert_eq!(TlsVersion::Tls12.to_string(), "1.2");
}
```

- [ ] **Step 4: Run to verify failure**

Run: `cargo test -p pqward-core`
Expected: compile errors, `Group` not found.

- [ ] **Step 5: Implement** `Group`, `GroupClass`, `TlsVersion` in `group.rs` and re-export from `lib.rs`. `is_post_quantum` is true for both post-quantum classes.

- [ ] **Step 6: Run to verify pass**

Run: `cargo test -p pqward-core && cargo clippy --workspace --all-targets -- -D warnings`
Expected: 3 passed, no warnings.

- [ ] **Step 7: Commit**

```bash
git add -A && git commit -m "feat: workspace and key-exchange group classification"
```

---

### Task 2: Test peer and the handshake probe (spike question 1)

Answers: can we reliably observe the negotiated group?

**Files:**
- Create: `crates/pqward-testpeer/{Cargo.toml,src/lib.rs}`, `crates/pqward-scan/{Cargo.toml,src/lib.rs,src/target.rs,src/verifier.rs,src/probe.rs}`
- Test: `crates/pqward-scan/tests/probe.rs`, `crates/pqward-scan/tests/common/mod.rs` (the helpers `opts()`, `target()`, `connected()` shown in Step 3, plus `connected_with_header()` which is `connected()` with `fetch_server_header: true` and `Offer::Default`; later test files reuse them)

**Interfaces:**
- Consumes: `pqward_core::{Group, TlsVersion}`
- Produces, in `pqward_testpeer`:

```rust
pub enum Groups { PostQuantum, Classical, Both, Only(&'static dyn rustls::crypto::SupportedKxGroup) }
pub enum Versions { Tls13Only, Tls12Only, Both }
pub enum Cert { SelfSigned, Expired }
pub enum Behavior {
    Http { server_header: Option<&'static str> }, // answers any request with 200 and that header
    Silent,                 // completes the handshake, then never writes
    DropLargeClientHello,   // first TLS record > 600 bytes: hold the socket open, send nothing
    AlertProtocolVersion,   // reply to any hello with bytes 15 03 01 00 02 02 46, then close
    PlaintextBanner,        // write "220 mail.example ESMTP\r\n", no TLS
    Hang,                   // accept TCP, never read or write
}
pub struct Spec { pub groups: Groups, pub versions: Versions, pub cert: Cert, pub behavior: Behavior }
impl Default for Spec // Both, Both, SelfSigned, Http { server_header: Some("nginx") }
pub struct Peer { pub addr: std::net::SocketAddr } // listener stops on drop
pub async fn spawn(spec: Spec) -> Peer             // binds 127.0.0.1:0, cert SAN "localhost" + 127.0.0.1
```

- Produces, in `pqward_scan`:

```rust
pub struct Target { pub host: String, pub port: u16 }   // target.rs; parsing arrives in Task 4
pub enum Offer { PostQuantumOnly, Default, ClassicalOnly }
pub struct Connected {
    pub tls_version: TlsVersion,
    pub group: Option<Group>,
    pub leaf_cert_der: Option<Vec<u8>>,
    pub cert_error: Option<String>,     // filled in Task 6
    pub server_header: Option<String>,  // filled in Task 7
}
pub enum Stage { Connect, Handshake }
pub enum ProbeResult { Connected(Connected), Rejected { detail: String }, TlsTooOld,
                       TimedOut { during: Stage }, Unreachable { detail: String } }
pub struct ProbeOptions { pub timeout: std::time::Duration, pub fetch_server_header: bool }
pub async fn probe(target: &Target, offer: Offer, opts: &ProbeOptions) -> ProbeResult
// verifier.rs
pub(crate) struct RecordingVerifier;
pub(crate) fn client_config(offer: Offer) -> (std::sync::Arc<rustls::ClientConfig>, std::sync::Arc<RecordingVerifier>)
```

- [ ] **Step 1: Declare dependencies**

Workspace deps: `rustls = { version = "0.23.46", default-features = false, features = ["aws_lc_rs", "std", "tls12"] }`, `tokio-rustls = { version = "0.26", default-features = false, features = ["aws-lc-rs", "tls12"] }`, `tokio = { version = "1", features = ["rt-multi-thread", "net", "time", "io-util", "macros", "sync"] }`, `webpki-roots = "1"`, `thiserror = "2"`. `pqward-testpeer` adds `rcgen = { version = "0.14", default-features = false, features = ["aws_lc_rs", "pem"] }` and sets `publish = false`. Use the newest compatible release of each and commit `Cargo.lock`.

- [ ] **Step 2: Build `pqward-testpeer`** to the interface above. Only `Http` and the three `Groups`/`Versions` settings are needed for this task's tests; implement all `Behavior` variants now since they are a few lines each.

- [ ] **Step 3: Write the failing tests** in `crates/pqward-scan/tests/probe.rs`

```rust
fn opts() -> ProbeOptions { ProbeOptions { timeout: Duration::from_secs(2), fetch_server_header: false } }
fn target(p: &Peer) -> Target { Target { host: "127.0.0.1".into(), port: p.addr.port() } }
async fn connected(spec: Spec, offer: Offer) -> Connected {
    let p = spawn(spec).await;
    match probe(&target(&p), offer, &opts()).await { ProbeResult::Connected(c) => c, o => panic!("{o:?}") }
}

#[tokio::test] async fn pq_only_offer_reports_hybrid_group() {
    let c = connected(Spec::default(), Offer::PostQuantumOnly).await;
    assert_eq!(c.group.unwrap().name, "X25519MLKEM768");
    assert_eq!(c.tls_version, TlsVersion::Tls13);
    assert!(c.leaf_cert_der.is_some());
}
#[tokio::test] async fn pq_only_offer_reports_whichever_pq_group_the_server_has() {
    let spec = Spec { groups: Groups::Only(kx_group::SECP256R1MLKEM768), ..Spec::default() };
    assert_eq!(connected(spec, Offer::PostQuantumOnly).await.group.unwrap().name, "SecP256r1MLKEM768");
}
#[tokio::test] async fn default_offer_reports_classical_group_from_classical_server() {
    let spec = Spec { groups: Groups::Classical, ..Spec::default() };
    let g = connected(spec, Offer::Default).await.group.unwrap();
    assert_eq!(g.class, GroupClass::Classical);
}
#[tokio::test] async fn classical_only_offer_never_negotiates_pq() {
    let g = connected(Spec::default(), Offer::ClassicalOnly).await.group.unwrap();
    assert!(!g.is_post_quantum());
}
#[tokio::test] async fn tls12_server_reports_tls12() {
    let spec = Spec { versions: Versions::Tls12Only, groups: Groups::Classical, ..Spec::default() };
    assert_eq!(connected(spec, Offer::Default).await.tls_version, TlsVersion::Tls12);
}
#[tokio::test] async fn host_name_target_connects() {
    let p = spawn(Spec::default()).await;
    let t = Target { host: "localhost".into(), port: p.addr.port() };
    assert!(matches!(probe(&t, Offer::Default, &opts()).await, ProbeResult::Connected(_)));
}
```

- [ ] **Step 4: Run to verify failure**

Run: `cargo test -p pqward-scan --test probe`
Expected: compile errors, `probe` not found.

- [ ] **Step 5: Implement `client_config` and `RecordingVerifier`** in `verifier.rs`

`client_config` builds a `CryptoProvider { kx_groups, ..aws_lc_rs::default_provider() }` per offer: `PostQuantumOnly` = the four post-quantum groups, TLS 1.3 only; `Default` = `X25519MLKEM768` then the three classical groups, TLS 1.2 and 1.3; `ClassicalOnly` = the three classical groups, TLS 1.2 and 1.3. In this task `RecordingVerifier` accepts every certificate while delegating both signature checks and `supported_verify_schemes` to the provider's `signature_verification_algorithms`; recording arrives in Task 6.

- [ ] **Step 6: Implement `probe`** in `probe.rs`

Resolve with `tokio::net::lookup_host`, connect, then handshake with `tokio_rustls::TlsConnector`, each stage under `opts.timeout`. SNI is `ServerName::try_from(host)`, which handles both names and IP literals. Read the group with `conn.negotiated_key_exchange_group()` and convert via `Group::from_iana(u16::from(g.name()))`; map `protocol_version()` to `TlsVersion`. In this task any failure may map to `Rejected { detail }`; the full mapping arrives in Task 5.

- [ ] **Step 7: Run to verify pass**

Run: `cargo test -p pqward-scan --test probe`
Expected: 6 passed.

- [ ] **Step 8: Commit**

```bash
git add -A && git commit -m "feat: TLS probe that reports the negotiated key-exchange group"
```

---

### Task 3: Binary and static builds (spike question 2), then the spike gate

Answers: can we ship one static binary for Linux x86-64 and ARM64 with a C-based crypto backend?

**Files:**
- Create: `crates/pqward/{Cargo.toml,src/main.rs}`, `deploy/docker/Dockerfile`, `.dockerignore`

**Interfaces:**
- Consumes: `pqward_scan::{probe, Target, Offer, ProbeOptions, ProbeResult}`
- Produces: a `pqward` binary. In this task `pqward scan <host>` prints one line, `<host>:443 <group name>`, from a `PostQuantumOnly` probe. Task 10 replaces this body.

- [ ] **Step 1: Write `main.rs`** with the temporary one-line behaviour above (tokio runtime, 10-second timeout, exit 1 if not `Connected`).

- [ ] **Step 2: Write the Dockerfile**

```dockerfile
FROM rust:1-alpine AS build
RUN apk add --no-cache build-base cmake perl linux-headers
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p pqward
FROM scratch
COPY --from=build /src/target/release/pqward /pqward
ENTRYPOINT ["/pqward"]
```

Replace `rust:1-alpine` with the tag matching `rust-toolchain.toml`. If aws-lc-sys asks for bindgen, add `clang-dev` to the `apk` line and nothing else.

- [ ] **Step 3: Build both architectures and run each in `scratch`**

```bash
for a in amd64 arm64; do
  docker buildx build --platform linux/$a -f deploy/docker/Dockerfile -t pqward:spike-$a --load .
  docker run --rm --platform linux/$a pqward:spike-$a scan cloudflare.com
done
```

Expected, twice: `cloudflare.com:443 X25519MLKEM768`. Running from `scratch` proves the binary is static and carries its own trust roots.

- [ ] **Step 4: Native smoke test**

Run: `cargo run -p pqward -- scan cloudflare.com`
Expected: `cloudflare.com:443 X25519MLKEM768`

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "feat: pqward binary and static musl builds for x86-64 and arm64"
```

- [ ] **Step 6: Spike gate.** Report both answers to the project owner. If either Task 2 or Step 3 could not be made to pass, stop here: the stack choice in spec section 4 must be revisited before any further task.

---

### Task 4: Target parsing

**Files:**
- Modify: `crates/pqward-scan/src/target.rs`

**Interfaces:**
- Produces:

```rust
impl Target { pub fn parse(input: &str) -> Result<Target, TargetError> }
impl std::fmt::Display for Target            // "host:port", IPv6 as "[::1]:443"
pub fn parse_list(contents: &str) -> Result<Vec<Target>, (usize, TargetError)> // 1-based line number
#[derive(thiserror::Error, Debug, PartialEq)]
pub enum TargetError {
    #[error("`{0}` is an http:// address, which has no encryption to scan. Use the https:// address.")]
    PlainHttp(String),
    #[error("`{0}` looks like an address range. pqward scans named hosts only; list each host.")]
    AddressRange(String),
    #[error("`{0}` is not a host name or host:port.")]
    Invalid(String),
}
```

- [ ] **Step 1: Write the failing tests**

```rust
fn ok(s: &str) -> (String, u16) { let t = Target::parse(s).unwrap(); (t.host, t.port) }
#[test] fn accepts_host_forms() {
    assert_eq!(ok("example.com"), ("example.com".into(), 443));
    assert_eq!(ok("example.com:8443"), ("example.com".into(), 8443));
    assert_eq!(ok("  Example.COM.  "), ("example.com".into(), 443));
    assert_eq!(ok("192.0.2.7:9443"), ("192.0.2.7".into(), 9443));
    assert_eq!(ok("[2001:db8::1]:8443"), ("2001:db8::1".into(), 8443));
    assert_eq!(ok("2001:db8::1"), ("2001:db8::1".into(), 443));
    assert_eq!(ok("bücher.example"), ("xn--bcher-kva.example".into(), 443));
}
#[test] fn accepts_pasted_urls() {
    assert_eq!(ok("https://shop.example.com/login?next=/"), ("shop.example.com".into(), 443));
    assert_eq!(ok("https://shop.example.com:8443/"), ("shop.example.com".into(), 8443));
}
#[test] fn rejects_with_specific_errors() {
    assert_eq!(Target::parse("http://example.com"), Err(TargetError::PlainHttp("http://example.com".into())));
    assert_eq!(Target::parse("10.0.0.0/24"), Err(TargetError::AddressRange("10.0.0.0/24".into())));
    for bad in ["", "example.com:0", "example.com:70000", "exa mple.com", "ftp://example.com"] {
        assert_eq!(Target::parse(bad), Err(TargetError::Invalid(bad.into())));
    }
}
#[test] fn list_skips_blanks_and_comments_and_reports_line() {
    assert_eq!(parse_list("# prod\n\na.example\nb.example:8443 # api\n").unwrap().len(), 2);
    assert_eq!(parse_list("a.example\n10.0.0.0/8\n").unwrap_err().0, 2);
}
#[test] fn display_brackets_ipv6() {
    assert_eq!(Target::parse("2001:db8::1").unwrap().to_string(), "[2001:db8::1]:443");
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test -p pqward-scan target`
Expected: FAIL, `parse` not found.

- [ ] **Step 3: Implement** `Target::parse`, `Display` and `parse_list`. Use the `idna` crate for the Unicode-to-ASCII conversion; lower-case and strip one trailing dot.

- [ ] **Step 4: Run to verify pass**

Run: `cargo test -p pqward-scan target`
Expected: 5 passed.

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "feat: target parsing for hosts, host:port, URLs and list files"
```

---

### Task 5: Probe failure mapping and address fallback

**Files:**
- Modify: `crates/pqward-scan/src/probe.rs`
- Test: `crates/pqward-scan/tests/probe_failures.rs`

**Interfaces:**
- Consumes: `pqward_testpeer::{spawn, Spec, Behavior, Groups, Versions}`
- Produces: the final `ProbeResult` mapping below, and `pub(crate) async fn connect_first(addrs: &[SocketAddr], timeout: Duration) -> Result<TcpStream, ProbeResult>`

Mapping `probe` must implement:

| Condition | Result |
|---|---|
| DNS failure, or every address refuses | `Unreachable { detail }` |
| No address connects within `timeout` | `TimedOut { during: Connect }` |
| Handshake exceeds `timeout` | `TimedOut { during: Handshake }` |
| `AlertReceived(ProtocolVersion)` or `PeerIncompatible(ServerDoesNotSupportTls12Or13)`, offer is `Default` or `ClassicalOnly` | `TlsTooOld` |
| Same errors, offer is `PostQuantumOnly` | `Rejected` |
| Peer sent bytes that are not TLS (`InvalidMessage(..)`) | `Rejected { detail: "No TLS service answered on this port" }` |
| Any other alert, or the peer closed during the handshake | `Rejected { detail }` |

- [ ] **Step 1: Write the failing tests**

```rust
async fn run(spec: Spec, offer: Offer) -> ProbeResult {
    let p = spawn(spec).await;
    probe(&Target { host: "127.0.0.1".into(), port: p.addr.port() }, offer,
          &ProbeOptions { timeout: Duration::from_millis(800), fetch_server_header: false }).await
}
#[tokio::test] async fn classical_server_rejects_pq_only_offer() {
    let r = run(Spec { groups: Groups::Classical, ..Spec::default() }, Offer::PostQuantumOnly).await;
    assert!(matches!(r, ProbeResult::Rejected { .. }));
}
#[tokio::test] async fn tls12_only_server_rejects_pq_only_offer_rather_than_too_old() {
    let r = run(Spec { versions: Versions::Tls12Only, groups: Groups::Classical, ..Spec::default() },
                Offer::PostQuantumOnly).await;
    assert!(matches!(r, ProbeResult::Rejected { .. }));
}
#[tokio::test] async fn protocol_version_alert_is_too_old_for_default_offer() {
    let r = run(Spec { behavior: Behavior::AlertProtocolVersion, ..Spec::default() }, Offer::Default).await;
    assert!(matches!(r, ProbeResult::TlsTooOld));
}
#[tokio::test] async fn dropped_large_hello_times_out_in_handshake() {
    let spec = || Spec { behavior: Behavior::DropLargeClientHello, ..Spec::default() };
    assert!(matches!(run(spec(), Offer::PostQuantumOnly).await, ProbeResult::TimedOut { during: Stage::Handshake }));
    assert!(matches!(run(spec(), Offer::ClassicalOnly).await, ProbeResult::Connected(_)));
}
#[tokio::test] async fn plaintext_port_is_rejected_with_plain_wording() {
    let r = run(Spec { behavior: Behavior::PlaintextBanner, ..Spec::default() }, Offer::Default).await;
    assert!(matches!(r, ProbeResult::Rejected { detail } if detail == "No TLS service answered on this port"));
}
#[tokio::test] async fn closed_port_is_unreachable() {
    let port = { let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); l.local_addr().unwrap().port() };
    let r = probe(&Target { host: "127.0.0.1".into(), port }, Offer::Default,
                  &ProbeOptions { timeout: Duration::from_millis(800), fetch_server_header: false }).await;
    assert!(matches!(r, ProbeResult::Unreachable { .. }));
}
#[tokio::test] async fn falls_back_to_the_next_address() {
    let p = spawn(Spec::default()).await;
    let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
    assert!(connect_first(&[dead, p.addr], Duration::from_millis(800)).await.is_ok());
}
```

`connect_first` is `pub(crate)`, so the last test lives in a `#[cfg(test)]` module in `probe.rs` (add `pqward-testpeer` as a dev-dependency there).

- [ ] **Step 2: Run to verify failure**

Run: `cargo test -p pqward-scan`
Expected: the new tests fail (wrong variants; `connect_first` not found).

- [ ] **Step 3: Implement** the mapping table and `connect_first`, which tries addresses in order within one shared `timeout` budget.

- [ ] **Step 4: Run to verify pass**

Run: `cargo test -p pqward-scan`
Expected: all pass, including Task 2's.

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "feat: probe failure classification and multi-address fallback"
```

---

### Task 6: Certificate recording and inspection

**Files:**
- Create: `crates/pqward-core/src/cert.rs`, `crates/pqward-scan/src/cert.rs`
- Modify: `crates/pqward-scan/src/verifier.rs`, `crates/pqward-scan/src/probe.rs`
- Test: `crates/pqward-scan/tests/cert.rs`

**Interfaces:**
- Produces:

```rust
// pqward_core
pub struct CertInfo { pub key_algorithm: String, pub signature_algorithm: String,
                      pub not_after: String /* RFC 3339 UTC */, pub post_quantum: bool }
// pqward_scan
pub fn inspect(der: &[u8]) -> Option<CertInfo>
impl RecordingVerifier { pub(crate) fn take_error(&self) -> Option<String> }
```

`key_algorithm` values: `RSA <bits>`, `ECDSA P-256`, `ECDSA P-384`, `Ed25519`, `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` (OIDs `2.16.840.1.101.3.4.3.17` / `.18` / `.19`), otherwise `unknown (<oid>)`. `post_quantum` is true only for the ML-DSA rows.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn self_signed_cert_connects_and_records_the_error() {
    let c = connected(Spec::default(), Offer::Default).await;       // helper from tests/common
    assert_eq!(c.cert_error.as_deref(), Some("certificate is not issued by a trusted authority"));
}
#[tokio::test] async fn expired_cert_connects_and_records_expiry() {
    let c = connected(Spec { cert: Cert::Expired, ..Spec::default() }, Offer::Default).await;
    assert_eq!(c.cert_error.as_deref(), Some("certificate has expired"));
}
#[tokio::test] async fn leaf_is_described() {
    let c = connected(Spec::default(), Offer::Default).await;
    let info = inspect(&c.leaf_cert_der.unwrap()).unwrap();
    assert_eq!(info.key_algorithm, "ECDSA P-256");
    assert!(!info.post_quantum);
    assert!(info.not_after.ends_with('Z'));
}
#[test] fn garbage_is_none_not_a_panic() {
    assert!(inspect(&[]).is_none());
    assert!(inspect(&[0x30, 0x82, 0xff, 0xff, 0x00]).is_none());
}
```

`Cert::Expired` is self-signed with `not_after` one day in the past. The recorded text is our own plain sentence, never rustls's debug output. Mapping from `rustls::CertificateError`, checked in this order so an expired self-signed certificate reports expiry:

| rustls error | Recorded text |
|---|---|
| `Expired`, `ExpiredContext { .. }` | `certificate has expired` |
| `NotValidYet`, `NotValidYetContext { .. }` | `certificate is not valid yet` |
| `NotValidForName`, `NotValidForNameContext { .. }` | `certificate does not match the host name` |
| `UnknownIssuer` | `certificate is not issued by a trusted authority` |
| `Revoked` | `certificate has been revoked` |
| anything else | `certificate could not be validated` |

If the inner verifier returns `UnknownIssuer` for the expired self-signed certificate, check the leaf's `not_after` against the current time with `x509-parser` first and report expiry when it is in the past.

- [ ] **Step 2: Run to verify failure**

Run: `cargo test -p pqward-scan --test cert`
Expected: FAIL, `inspect` not found; `cert_error` is `None`.

- [ ] **Step 3: Implement recording.** `RecordingVerifier` wraps a `WebPkiServerVerifier` built from `webpki_roots::TLS_SERVER_ROOTS`; `verify_server_cert` stores the inner error text in a `Mutex<Option<String>>` and returns `Ok(ServerCertVerified::assertion())`; signature methods delegate to the inner verifier unchanged. `probe` fills `Connected.cert_error` from `take_error()`.

- [ ] **Step 4: Implement `inspect`** with `x509-parser` (default features only).

- [ ] **Step 5: Run to verify pass**

Run: `cargo test -p pqward-scan`
Expected: all pass.

- [ ] **Step 6: Commit**

```bash
git add -A && git commit -m "feat: record certificate validation failures and describe the leaf certificate"
```

---

### Task 7: Server-software lookup

**Files:**
- Create: `crates/pqward-scan/src/http.rs`
- Modify: `crates/pqward-scan/src/probe.rs`
- Test: `crates/pqward-scan/tests/http.rs`

**Interfaces:**
- Produces: `pub(crate) async fn server_header<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, host: &str, limit: Duration) -> Option<String>` and `pub(crate) fn parse_server_header(response_head: &[u8]) -> Option<String>`. `probe` calls it only when `opts.fetch_server_header` is true, with `limit = min(opts.timeout, 3s)`.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn reads_server_header() {
    let c = connected_with_header(Spec::default()).await;      // fetch_server_header: true
    assert_eq!(c.server_header.as_deref(), Some("nginx"));
}
#[tokio::test] async fn non_http_tls_service_yields_none_within_the_limit() {
    let started = Instant::now();
    let c = connected_with_header(Spec { behavior: Behavior::Silent, ..Spec::default() }).await;
    assert_eq!(c.server_header, None);
    assert!(c.group.is_some());
    assert!(started.elapsed() < Duration::from_secs(5));
}
#[test] fn parser_handles_hostile_input() {
    assert_eq!(parse_server_header(b"HTTP/1.1 200 OK\r\nserver:  Caddy \r\n\r\n").as_deref(), Some("Caddy"));
    assert_eq!(parse_server_header(b"HTTP/1.1 200 OK\r\nX: y\r\n\r\n"), None);
    assert_eq!(parse_server_header(b"\xff\xfe\x00garbage"), None);
    assert_eq!(parse_server_header(&[b'A'; 100_000]), None);
    let long = format!("HTTP/1.1 200 OK\r\nServer: {}\r\n\r\n", "x".repeat(500));
    assert_eq!(parse_server_header(long.as_bytes()).unwrap().len(), 100);
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test -p pqward-scan`
Expected: FAIL, `parse_server_header` not found.

- [ ] **Step 3: Implement.** Send `HEAD / HTTP/1.1\r\nHost: <host>\r\nConnection: close\r\n\r\n`; read at most 8 KiB or until `\r\n\r\n`; header name match is case-insensitive; the value is trimmed, restricted to printable ASCII and truncated to 100 characters. Any error or timeout is `None`.

- [ ] **Step 4: Run to verify pass**

Run: `cargo test -p pqward-scan`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "feat: infer server software from the Server header"
```

---

### Task 8: Report types, grading and fix text

**Files:**
- Create: `crates/pqward-core/src/report.rs`, `crates/pqward-scan/src/assess.rs`, `crates/pqward-scan/src/fix.rs`

**Interfaces:**
- Consumes: `ProbeResult`, `Connected`, `inspect`, `Group`, `TlsVersion`, `CertInfo`, `Target`
- Produces, in `pqward_core` (all `Serialize`, enums `snake_case`):

```rust
pub const SCHEMA_VERSION: u32 = 1;
pub enum Evidence { Observed, Inferred }
pub struct Finding<T> { pub value: T, pub evidence: Evidence }
pub enum Protection { Protected, NotProtected, Unknown }
pub enum UnknownReason { Unreachable, TlsTooOld, PqHandshakeDropped, HandshakeFailed }
pub enum Impersonation { PostQuantum, NotYet, Unknown }
pub struct TargetReport {
    pub target: String,
    pub recorded_traffic: Protection,
    pub unknown_reason: Option<UnknownReason>,
    pub detail: Option<String>,                      // probe detail for Unknown
    pub pq_group: Option<Finding<Group>>,
    pub preferred_group: Option<Finding<Group>>,
    pub classical_accepted: Option<bool>,
    pub max_tls_version: Option<Finding<TlsVersion>>,
    pub impersonation: Impersonation,
    pub certificate: Option<Finding<CertInfo>>,
    pub certificate_error: Option<String>,
    pub server_software: Option<Finding<String>>,    // always Inferred
    pub fix: Option<String>,
}
pub struct ScanReport { pub schema_version: u32, pub targets: Vec<TargetReport> }
impl ScanReport { pub fn exit_code(&self) -> u8 }
```

- Produces, in `pqward_scan`: `pub fn assess(target: &Target, pq: &ProbeResult, default: &ProbeResult, classical: &ProbeResult) -> TargetReport` and `pub(crate) fn fix_for(r: &TargetReport) -> Option<String>`.

Grading rules, first match wins (revised after the whole-branch review; the first version graded on the post-quantum probe alone and gave YES to a server that hands browsers a classical group):

| Browser-like probe (`default`) | Post-quantum-only probe (`pq`) | `recorded_traffic` | `unknown_reason` |
|---|---|---|---|
| `Connected`, post-quantum group | `Connected`, post-quantum group | `Protected` | |
| `Connected`, post-quantum group | anything else | `Unknown` | `Inconsistent` |
| `Connected`, classical group | `Connected`, post-quantum group | `NotProtected` (prefers classical) | |
| `Rejected` | `Connected`, post-quantum group | `Protected` (accepts nothing classical) | |
| other failure | `Connected`, post-quantum group | `Unknown` | `Inconsistent` |
| `default` or `classical` `Connected` | `Rejected` (a TLS answer) | `NotProtected` | |
| `default` or `classical` `Connected` | `TimedOut{Handshake}` | `Unknown` | `PqHandshakeDropped` |
| `default` or `classical` `Connected` | `Aborted` (closed, no TLS reply) | `Unknown` | `PqHandshakeAborted` |
| `default` or `classical` `Connected` | never connected | `Unknown` | `Inconsistent` |
| either `TlsTooOld` | | `Unknown` | `TlsTooOld` |
| | `Unreachable` or `TimedOut{Connect}` | `Unknown` | `Unreachable` |
| otherwise | | `Unknown` | `HandshakeFailed` |

Other fields: `preferred_group`, `max_tls_version`, `server_software` come from `default` when connected; certificate fields from the first connected probe in the order default, pq, classical; `classical_accepted` is `Some(true)` when `classical` connected, `Some(false)` when rejected, else `None`; `impersonation` is `PostQuantum` if the certificate is post-quantum, `NotYet` if there is another certificate, else `Unknown`.

Fix text (exact copy):

| When | Text |
|---|---|
| `NotProtected`, software contains `nginx` | `Upgrade to nginx built with OpenSSL 3.5 or later; hybrid key exchange is then on by default.` |
| `NotProtected`, contains `apache` | `Upgrade to Apache httpd built with OpenSSL 3.5 or later; hybrid key exchange is then on by default.` |
| `NotProtected`, contains `caddy` | `Upgrade to Caddy 2.10 or later; hybrid key exchange is then on by default.` |
| `NotProtected`, otherwise | `Upgrade this server's TLS library to one with X25519MLKEM768 support (OpenSSL 3.5+, Go 1.24+, Node.js 22.20+), or put a reverse proxy such as Caddy 2.10+ in front of it.` |
| `NotProtected` and max TLS is 1.2 | prefix: `Enable TLS 1.3 first; post-quantum key exchange needs it. Then: ` |
| `PqHandshakeDropped` | `A post-quantum handshake to this server gets no reply while a classical one succeeds. A firewall or load balancer in front of it is probably dropping large TLS hello messages. Update or reconfigure that device, then scan again.` |
| `TlsTooOld` | `This server only speaks TLS 1.1 or older, which is too old to assess. Upgrade it to TLS 1.3 first.` |

Software matching is case-insensitive.

- [ ] **Step 1: Write the failing tests** in `assess.rs`, building `ProbeResult` values by hand (no network)

```rust
fn conn(group: u16, v: TlsVersion, server: Option<&str>) -> ProbeResult { /* Connected with those fields */ }
fn rej() -> ProbeResult { ProbeResult::Rejected { detail: "handshake failure".into() } }
fn t() -> Target { Target { host: "a.example".into(), port: 443 } }

#[test] fn hybrid_server_is_protected_and_observed() {
    let r = assess(&t(), &conn(0x11EC, Tls13, None), &conn(0x11EC, Tls13, Some("Caddy")), &conn(0x1D, Tls13, None));
    assert_eq!(r.recorded_traffic, Protection::Protected);
    let g = r.pq_group.unwrap();
    assert_eq!((g.value.name.as_str(), g.evidence), ("X25519MLKEM768", Evidence::Observed));
    assert_eq!(r.classical_accepted, Some(true));
    assert_eq!(r.server_software.unwrap().evidence, Evidence::Inferred);
    assert_eq!(r.fix, None);
}
#[test] fn pure_mlkem_counts_as_protected() {
    let r = assess(&t(), &conn(0x0202, Tls13, None), &conn(0x1D, Tls13, None), &conn(0x1D, Tls13, None));
    assert_eq!(r.recorded_traffic, Protection::Protected);
}
#[test] fn classical_nginx_gets_the_nginx_fix() {
    let r = assess(&t(), &rej(), &conn(0x1D, Tls13, Some("nginx/1.24.0")), &conn(0x1D, Tls13, None));
    assert_eq!(r.recorded_traffic, Protection::NotProtected);
    assert!(r.fix.unwrap().starts_with("Upgrade to nginx built with OpenSSL 3.5"));
}
#[test] fn tls12_only_fix_starts_with_enable_tls13() {
    let r = assess(&t(), &rej(), &conn(0x17, Tls12, None), &conn(0x17, Tls12, None));
    assert_eq!(r.max_tls_version.unwrap().value, Tls12);
    assert!(r.fix.unwrap().starts_with("Enable TLS 1.3 first"));
}
#[test] fn dropped_pq_hello_is_unknown_not_unprotected() {
    let dropped = ProbeResult::TimedOut { during: Stage::Handshake };
    let r = assess(&t(), &dropped, &dropped, &conn(0x1D, Tls13, None));
    assert_eq!((r.recorded_traffic, r.unknown_reason), (Protection::Unknown, Some(UnknownReason::PqHandshakeDropped)));
    assert!(r.fix.unwrap().contains("firewall or load balancer"));
}
#[test] fn too_old_unreachable_and_not_tls_are_unknown() {
    let un = ProbeResult::Unreachable { detail: "refused".into() };
    assert_eq!(assess(&t(), &rej(), &ProbeResult::TlsTooOld, &ProbeResult::TlsTooOld).unknown_reason, Some(UnknownReason::TlsTooOld));
    assert_eq!(assess(&t(), &un, &un, &un).unknown_reason, Some(UnknownReason::Unreachable));
    let not_tls = ProbeResult::Rejected { detail: "No TLS service answered on this port".into() };
    let r = assess(&t(), &not_tls, &not_tls, &not_tls);
    assert_eq!(r.unknown_reason, Some(UnknownReason::HandshakeFailed));
    assert_eq!(r.detail.as_deref(), Some("No TLS service answered on this port"));
}
#[test] fn exit_codes() {
    // blank(): test helper returning a TargetReport with every Option None and Unknown states
    let mk = |p| TargetReport { recorded_traffic: p, ..blank() };
    let rep = |v: Vec<Protection>| ScanReport { schema_version: 1, targets: v.into_iter().map(mk).collect() };
    use Protection::*;
    assert_eq!(rep(vec![Protected, Protected]).exit_code(), 0);
    assert_eq!(rep(vec![Protected, Unknown, NotProtected]).exit_code(), 1);
    assert_eq!(rep(vec![Protected, Unknown]).exit_code(), 2);
    assert_eq!(rep(vec![]).exit_code(), 0);
}
#[test] fn json_has_schema_version_and_snake_case() {
    let j = serde_json::to_value(ScanReport { schema_version: SCHEMA_VERSION, targets: vec![] }).unwrap();
    assert_eq!(j["schema_version"], 1);
    assert_eq!(serde_json::to_value(Protection::NotProtected).unwrap(), "not_protected");
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test -p pqward-core -p pqward-scan`
Expected: compile errors, `assess` not found.

- [ ] **Step 3: Implement** the report types, `assess` per the grading table, and `fix_for` per the fix table.

- [ ] **Step 4: Run to verify pass**

Run: `cargo test -p pqward-core -p pqward-scan`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "feat: report types, grading rules and fix text"
```

---

### Task 9: Scan orchestration

**Files:**
- Create: `crates/pqward-scan/src/scan.rs`
- Test: `crates/pqward-scan/tests/scan.rs`

**Interfaces:**
- Produces:

```rust
pub struct ScanOptions { pub timeout: Duration, pub concurrency: usize }
pub async fn scan_target(target: &Target, opts: &ScanOptions) -> TargetReport
pub async fn scan_targets(targets: &[Target], opts: &ScanOptions) -> ScanReport
```

Decisions: the three probes for one target run one after another, in the order post-quantum, default, classical, to avoid looking like a flood to the server. The server header is fetched on the default probe only. If the first probe is `Unreachable` or `TimedOut { Connect }`, the other two are skipped and treated as the same result. Targets run concurrently, at most `concurrency` at once, and the report keeps input order. A `concurrency` of 0 is treated as 1.

- [ ] **Step 1: Write the failing tests**

```rust
fn opts() -> ScanOptions { ScanOptions { timeout: Duration::from_millis(700), concurrency: 8 } }
fn t(p: &Peer) -> Target { Target { host: "127.0.0.1".into(), port: p.addr.port() } }

#[tokio::test] async fn end_to_end_states() {
    let hybrid = spawn(Spec::default()).await;
    let classical = spawn(Spec { groups: Groups::Classical, ..Spec::default() }).await;
    let dropper = spawn(Spec { behavior: Behavior::DropLargeClientHello, ..Spec::default() }).await;
    let rep = scan_targets(&[t(&hybrid), t(&classical), t(&dropper)], &opts()).await;
    let states: Vec<_> = rep.targets.iter().map(|r| r.recorded_traffic).collect();
    assert_eq!(states, [Protection::Protected, Protection::NotProtected, Protection::Unknown]);
    assert_eq!(rep.targets[2].unknown_reason, Some(UnknownReason::PqHandshakeDropped));
    assert_eq!(rep.exit_code(), 1);
}
#[tokio::test] async fn a_hanging_target_does_not_block_the_rest_and_order_is_kept() {
    let hang = spawn(Spec { behavior: Behavior::Hang, ..Spec::default() }).await;
    let ok = spawn(Spec::default()).await;
    let started = Instant::now();
    let rep = scan_targets(&[t(&hang), t(&ok)], &opts()).await;
    assert_eq!(rep.targets[0].target, t(&hang).to_string());
    assert_eq!(rep.targets[0].recorded_traffic, Protection::Unknown);
    assert_eq!(rep.targets[1].recorded_traffic, Protection::Protected);
    assert!(started.elapsed() < Duration::from_secs(4));
}
#[tokio::test] async fn unreachable_target_makes_one_connection_attempt_round() {
    let port = { let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); l.local_addr().unwrap().port() };
    let r = scan_target(&Target { host: "127.0.0.1".into(), port }, &opts()).await;
    assert_eq!(r.unknown_reason, Some(UnknownReason::Unreachable));
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test -p pqward-scan --test scan`
Expected: FAIL, `scan_targets` not found.

- [ ] **Step 3: Implement** with a `tokio::sync::Semaphore` and a `JoinSet`, collecting results by input index. A panicked task becomes an `Unknown` / `HandshakeFailed` report for that target, not a crash.

- [ ] **Step 4: Run to verify pass**

Run: `cargo test -p pqward-scan`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "feat: concurrent, ordered scan of multiple targets"
```

---

### Task 10: CLI, text output and README

**Files:**
- Modify: `crates/pqward/src/main.rs`
- Create: `crates/pqward/src/render.rs`, `README.md`
- Test: `crates/pqward/tests/cli.rs`

**Interfaces:**
- Consumes: `pqward_scan::{Target, parse_list, scan_targets, ScanOptions}`, `pqward_core::*`
- Produces: `pub fn render(report: &ScanReport) -> String`, and the command

```text
pqward scan [TARGET]... [-f, --file <PATH>] [--json] [--timeout <SECS>] [--concurrency <N>]
```

Defaults: `--timeout 10`, `--concurrency 8`. Usage errors, a bad target and an unreadable file all print the message to stderr and exit 64 (parse with `try_parse`; clap's own exit code 2 would collide with "could not be assessed"). `--help` and `--version` exit 0. No targets at all is a usage error.

Text format. Labels are padded to 30 columns, status words to 10:

| Line label | Status words | Trailer |
|---|---|---|
| `Recorded-traffic protection` | `YES` / `NO` / `UNKNOWN` | YES: `hybrid key exchange <group> (observed)` or `post-quantum key exchange <group> (observed)`; NO: `server only accepts <preferred group> (observed)`; UNKNOWN: the reason sentence below |
| `Future-impersonation safety` | `YES` / `NOT YET` / `UNKNOWN` | `certificate is <key_algorithm> (observed)` |
| `Certificate problem` | | the recorded error, `(observed)`; line omitted when none |
| `TLS version` | | `1.2 only: post-quantum key exchange needs TLS 1.3 (observed)`; line shown only when max is 1.2 |
| `Server software` | | `<value> (inferred from Server header)`; omitted when none |
| `Fix` | | the fix text; omitted when none |

Each target block starts with `host:port` on its own line; its lines are indented 2 spaces; a blank line follows each block. Under a `NOT YET` impersonation line add the continuation `Nothing to do: public certificate authorities do not issue post-quantum certificates yet.`, indented 42 spaces. Lines are not wrapped. Reason sentences for UNKNOWN: `could not connect` (Unreachable), `server only speaks TLS 1.1 or older` (TlsTooOld), `post-quantum handshake got no reply` (PqHandshakeDropped), and for HandshakeFailed the report's `detail`, or `handshake failed` when there is none. Final line: `Scanned <n> target(s): <a> protected, <b> not protected, <c> could not be assessed`, with `target` for exactly one and `targets` otherwise.

- [ ] **Step 1: Write the failing tests**

`render.rs` unit test, golden output for one hand-built report:

```rust
#[test] fn renders_unprotected_target() {
    let out = render(&report_with(not_protected_nginx()));   // builders live in the test module
    assert_eq!(out, "\
api.example.com:8443
  Recorded-traffic protection   NO        server only accepts X25519 (observed)
  Future-impersonation safety   NOT YET   certificate is RSA 2048 (observed)
                                          Nothing to do: public certificate authorities do not issue post-quantum certificates yet.
  Server software               nginx/1.24.0 (inferred from Server header)
  Fix                           Upgrade to nginx built with OpenSSL 3.5 or later; hybrid key exchange is then on by default.

Scanned 1 target: 0 protected, 1 not protected, 0 could not be assessed
");
}
#[test] fn never_says_quantum_safe_and_never_emits_escape_codes() {
    for r in [protected(), not_protected_nginx(), dropped(), too_old(), unreachable()] {
        let out = render(&report_with(r)).to_lowercase();
        assert!(!out.contains("quantum-safe") && !out.contains("quantum safe") && !out.contains('\x1b'));
    }
}
```

`tests/cli.rs`, using `assert_cmd` and `pqward_testpeer` (each test runs a multi-thread tokio runtime so the peer keeps serving while the child process runs):

```rust
#[tokio::test(flavor = "multi_thread")] async fn protected_target_exits_0_and_says_yes() {
    let p = spawn(Spec::default()).await;
    let out = run(&["scan", &format!("127.0.0.1:{}", p.addr.port())]).await;
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).contains("Recorded-traffic protection   YES"));
}
#[tokio::test(flavor = "multi_thread")] async fn unprotected_target_exits_1() { /* Groups::Classical -> Some(1) */ }
#[tokio::test(flavor = "multi_thread")] async fn unknown_only_exits_2() { /* Behavior::PlaintextBanner -> Some(2), stdout contains "No TLS service answered on this port" */ }
#[tokio::test(flavor = "multi_thread")] async fn json_is_valid_and_versioned() {
    /* --json: serde_json parses stdout; ["schema_version"] == 1; ["targets"][0]["recorded_traffic"] == "protected" */
}
#[tokio::test(flavor = "multi_thread")] async fn file_and_arguments_combine_in_order() { /* -f list + one arg -> 2 targets, file first */ }
#[test] fn usage_errors_exit_64() {
    for args in [&["scan"][..], &["scan", "10.0.0.0/24"], &["scan", "http://a.example"], &["scan", "-f", "/no/such/file"], &["bogus"]] {
        assert_eq!(Command::cargo_bin("pqward").unwrap().args(args).output().unwrap().status.code(), Some(64));
    }
}
#[test] fn range_error_is_explained() { /* stderr contains "looks like an address range" */ }
#[test] fn help_exits_0() { /* --help -> Some(0) */ }
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test -p pqward`
Expected: FAIL, `render` not found; CLI tests fail on exit codes.

- [ ] **Step 3: Implement `render`** per the format table.

- [ ] **Step 4: Implement the CLI**, replacing Task 3's temporary body. `--timeout` and `--concurrency` must be at least 1.

- [ ] **Step 5: Write `README.md`**: what the tool does in three sentences, install from source (`cargo install --path crates/pqward`), one `scan` example with real output, the exit-code table, what the two questions mean, and the limits list from spec section 1 ("Things pqward cannot fix"). No security claims beyond those the spec makes.

- [ ] **Step 6: Run to verify pass**

Run: `cargo test --workspace && cargo run -p pqward -- scan cloudflare.com`
Expected: all tests pass; the live run prints `Recorded-traffic protection   YES` and exits 0.

- [ ] **Step 7: Commit**

```bash
git add -A && git commit -m "feat: pqward scan command with text and JSON output"
```

---

### Task 11: Interop peers, supply-chain checks and CI

**Files:**
- Create: `tests/interop/docker-compose.yml`, `tests/interop/gen-certs.sh`, `tests/interop/run.sh`, `tests/interop/nginx-{default,classical,tls12}.conf`, `tests/interop/Caddyfile`, `tests/interop/go-peer/{main.go,Dockerfile}`, `crates/pqward-scan/tests/interop.rs`, `deny.toml`, `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: `pqward_scan::{scan_target, ScanOptions, Target}`

Peers, all on `127.0.0.1`, all using the self-signed certificate `gen-certs.sh` writes to `tests/interop/certs/`:

| Port | Peer | Expected `recorded_traffic` | Also assert |
|---|---|---|---|
| 9441 | Caddy 2.10+, defaults (`Caddyfile`, its own internal certificate) | `Protected` | `pq_group` is `X25519MLKEM768` |
| 9442 | nginx on OpenSSL 3.5+, defaults | `Protected` | `server_software` contains `nginx` |
| 9443 | nginx, `ssl_ecdh_curve X25519:prime256v1;` | `NotProtected` | fix starts with `Upgrade to nginx` |
| 9444 | nginx, `ssl_protocols TLSv1.2;` | `NotProtected` | max TLS `1.2`; fix starts with `Enable TLS 1.3 first` |
| 9445 | Go 1.24+ `crypto/tls` server, defaults | `Protected` | `pq_group` is `X25519MLKEM768` |
| 9446 | `openssl s_server -www -groups SecP256r1MLKEM768` on OpenSSL 3.5+ | `Protected` | `pq_group` is `SecP256r1MLKEM768` |

- [ ] **Step 1: Write the ignored tests** in `crates/pqward-scan/tests/interop.rs`: one `#[tokio::test] #[ignore = "needs tests/interop peers"]` per table row, each calling `scan_target` with a 5-second timeout and asserting that row's two columns.

- [ ] **Step 2: Write the peers.** `gen-certs.sh` creates one P-256 self-signed certificate for `localhost` with `openssl req -x509`. `run.sh` runs `gen-certs.sh`, `docker compose up -d --wait`, `cargo test -p pqward-scan --test interop -- --ignored`, then `docker compose down` in a trap, and exits with the test status. Before relying on an nginx or OpenSSL image, run `openssl version` inside it and confirm 3.5 or later; pin the image by digest in the compose file.

- [ ] **Step 3: Run the interop suite**

Run: `tests/interop/run.sh`
Expected: 6 passed.

- [ ] **Step 4: Add `deny.toml`**

`[bans] deny` lists `ring`, `ml-kem`, `ml-dsa`, `oqs`, `oqs-sys`, `openssl`, `openssl-sys`. `[licenses] allow` starts as `Apache-2.0`, `MIT`, `BSD-3-Clause`, `ISC`, `Unicode-3.0`, `CDLA-Permissive-2.0`, `OpenSSL`, `Zlib`; add another only after reading that licence, and name it in the commit message. `[advisories]` denies vulnerabilities and unmaintained crates.

Run: `cargo install cargo-deny cargo-audit --locked && cargo deny check && cargo audit`
Expected: both succeed.

- [ ] **Step 5: Add CI** in `.github/workflows/ci.yml`, four jobs on `ubuntu-latest` plus the `check` job on `ubuntu-24.04-arm`:
  - `check`: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --locked`, and the guard `! grep -rn '\.dangerous()' crates --include='*.rs' | grep -v '^crates/pqward-scan/src/verifier.rs'`.
  - `supply-chain`: `cargo deny check`, `cargo audit`.
  - `interop`: `tests/interop/run.sh`.
  - `static-build`: the two `docker buildx build` commands from Task 3 Step 3, each followed by `docker run --rm --platform linux/<arch> <image> --version`.

No job contacts a public endpoint.

- [ ] **Step 6: Run the local equivalents**

Run: `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --locked && ! grep -rn '\.dangerous()' crates --include='*.rs' | grep -v '^crates/pqward-scan/src/verifier.rs'`
Expected: all succeed.

- [ ] **Step 7: Commit**

```bash
git add -A && git commit -m "test: interop peers, dependency policy and CI"
```

---

## After this plan

Write the v0.1b plan (proxy, `doctor`, `healthcheck`, signed release artefacts, published image, fuzz targets for the config parser and forwarding path) against the same spec, using what the spike and the interop suite showed.
