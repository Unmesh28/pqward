# QuantumKit Proxy, Doctor and Packaging (v0.1b) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship `quantumkit proxy`, `quantumkit doctor` and `quantumkit healthcheck`, close the gaps the scan review left, and package the binary.

**Architecture:** A new `qk-proxy` library crate terminates TLS with rustls under a named policy and forwards HTTP with hyper to one upstream. It exposes `start(config) -> Running`, so tests run real proxies in-process against real clients (`qk_scan::probe` for handshakes, a small TLS HTTP client for requests). The `quantumkit` binary adds subcommands on top.

**Tech Stack:** as v0.1a, plus hyper 1.x, hyper-util, http-body-util, hyper-rustls (aws-lc-rs, no native roots), toml, tracing + tracing-subscriber (JSON), rcgen (dev certificates).

**Spec:** `docs/superpowers/specs/2026-11-18-quantumkit-design.md` sections 5.2, 5.3, 5.5, 7.

**Execution:** native (the owner chose it for v0.1a and asked for no check-ins until the work is done).

## Global Constraints

- Everything in the v0.1a plan's Global Constraints still holds.
- Policies: `prefer` = TLS 1.3 and 1.2; groups `X25519MLKEM768`, `SECP256R1MLKEM768`, `MLKEM1024`, `MLKEM768`, then `X25519`, `SECP256R1`, `SECP384R1`. `require` = TLS 1.3 only, the four post-quantum groups only. Default is `prefer`.
- A client that offers both a hybrid and a classical group must get the hybrid under `prefer`. This is tested with a browser-like offer.
- `require` has no code path that completes a classical handshake.
- The proxy refuses to start on a configuration it cannot honour: unreadable or mismatched certificate and key, unparsable upstream, unknown config keys.
- Upstream TLS is verified against public roots by default, `--upstream-ca` for a private CA, `--upstream-pin sha256:<64 hex>` to pin the upstream public key. There is no skip-verification option. `.dangerous()` may additionally appear in `crates/qk-proxy/src/pin.rs`, whose verifier only ever narrows trust to one key.
- Admin port (`/healthz`, `/metrics`) binds `127.0.0.1:9090` by default; a non-loopback `--admin-listen` logs a warning at start.
- Private key bytes never reach a log line, an error message or `Debug` output.
- Every network operation has a timeout; every buffer a limit. Defaults: handshake 10 s, request headers 10 s, upstream response 30 s, max header bytes 64 KiB, max request body 100 MiB, max connections 1024, shutdown grace 30 s.
- Reload validates first and keeps the old configuration on failure.
- JSON log lines go to stdout, one per event; human messages and errors go to stderr.
- Exit codes: `proxy` 0 after a clean shutdown, 64 on usage or configuration error; `doctor` 0 when no check failed, 1 when one did; `healthcheck` 0 healthy, 1 not.

## Review Focus

1. A client that offers hybrid and classical together (every current browser) gets classical from a proxy in `prefer`: the exact flaw the scan review found in other servers. Test in Task 3.
2. The upstream is down or slow: the client gets 502 or 504 promptly, the proxy stays up, and the next request works once the upstream returns. Test in Task 5.
3. A client opens a connection and sends nothing, or sends headers one byte at a time: the connection is closed at the timeout and does not hold a slot forever. Test in Task 5.
4. The certificate file is replaced and the proxy is told to reload with a broken file: existing and new connections keep working on the old certificate. Test in Task 7.
5. An operator points `--to` at an `https://` upstream with a self-signed certificate: the proxy refuses to forward (502) rather than silently trusting it, and `doctor` prints the pin to use. Tests in Tasks 6 and 9.

---

## File Structure

```text
crates/qk-proxy/src/lib.rs        re-exports
crates/qk-proxy/src/config.rs     ProxyConfig, Policy, Limits, Upstream, CertSource, TOML, validation
crates/qk-proxy/src/tls.rs        server TLS config per policy, PEM loading, dev certificate, key-permission check
crates/qk-proxy/src/metrics.rs    counters and Prometheus text
crates/qk-proxy/src/admin.rs      /healthz and /metrics listener
crates/qk-proxy/src/forward.rs    request forwarding, header rules, error responses
crates/qk-proxy/src/upstream.rs   upstream client, trust options, observed upstream leg
crates/qk-proxy/src/pin.rs        public-key pinning verifier
crates/qk-proxy/src/server.rs     accept loop, handshake accounting, shutdown, reload
crates/quantumkit/src/main.rs     subcommands
crates/quantumkit/src/doctor.rs   checks and their report
crates/quantumkit/src/logging.rs  tracing setup
fuzz/                             cargo-fuzz targets
```

---

### Task 1: Close the scan review's deferred items

**Files:** `crates/qk-scan/src/{target,probe,verifier,assess,fix,http}.rs`, `crates/qk-core/src/report.rs`, `crates/quantumkit/src/{main,render}.rs`, `README.md`, `deploy/docker/Dockerfile`, `.github/workflows/ci.yml`

**Produces:** `Connected.cipher_suite: Option<String>`; `TargetReport.cipher: Option<Finding<String>>`.

- [ ] Tests first, then code, for each:
  - `--timeout` accepts 1..=300 and `--concurrency` 1..=256; values outside are usage errors (exit 64). Test `flag_upper_bounds_are_usage_errors`.
  - Host names rustls would refuse (`-lead.example`, `a.b-.example`, `443`) are `TargetError::Invalid`; `1.2.3.4-9` is `AddressRange`. Test `rejects_names_tls_cannot_use`.
  - Target errors never echo control characters: they are replaced with `?`. Test `error_text_has_no_control_characters`.
  - A self-signed certificate is reported as `certificate is self-signed, so nothing vouches for this server` (after the expiry checks, before the issuer check). Test with a fixture made by `openssl req -x509`.
  - Three handshake timeouts give detail `no reply to any TLS handshake`; an unresolved host renders `host name could not be resolved`. Tests in `assess.rs` and `render.rs`.
  - Under a `Certificate problem` line the text adds, indented 32 spaces: `The server's identity is unproven, so this result describes whatever answered.`
  - NotProtected without a preferred group renders `server refused every post-quantum key exchange QuantumKit can offer (observed)`.
  - Software-specific fix text ends with ` (Assumes <name>, named in the Server header, terminates TLS here.)` where `<name>` is `nginx`, `Apache httpd` or `Caddy`.
  - The `Host` header carries a non-default port. Test in `http.rs`.
  - The negotiated cipher suite of the browser-like probe is recorded. When its name contains `AES_128`, text output adds `  Symmetric cipher              AES-128 (observed). Informational: AES-256 gives a wider margin.` Tests in `assess.rs`, `render.rs`.
- [ ] README: `cargo install --locked`; limits list gains the SecP384r1MLKEM1024 note; verifier comment says what is sent.
- [ ] Dockerfile: exact Rust tag, `USER 65532:65532`. CI: actions pinned by commit SHA, pinned tool versions, explicit toolchain install, weekly scheduled run of the supply-chain job.
- [ ] Run `cargo test --workspace --locked`, clippy, fmt, the guard, `cargo deny check`. Commit `fix: close deferred scan review items and report AES-128`.

### Task 2: Proxy configuration

**Files:** `crates/qk-proxy/{Cargo.toml,src/lib.rs,src/config.rs}`

**Produces:**

```rust
pub enum Policy { Prefer, Require }                       // "prefer" | "require"
pub enum Scheme { Http, Https }
pub struct Upstream { pub scheme: Scheme, pub host: String, pub port: u16 }
impl Upstream { pub fn parse(s: &str) -> Result<Upstream, ConfigError>; pub fn is_loopback(&self) -> bool; pub fn authority(&self) -> String }
pub enum CertSource { Files { cert: PathBuf, key: PathBuf }, Dev }
pub struct UpstreamTls { pub ca: Option<PathBuf>, pub pin: Option<String> }
pub struct Limits { pub max_connections: usize, pub handshake_timeout: Duration, pub header_timeout: Duration,
                    pub upstream_timeout: Duration, pub max_header_bytes: usize, pub max_body_bytes: u64,
                    pub shutdown_grace: Duration }
pub struct ProxyConfig { pub listen: SocketAddr, pub upstream: Upstream, pub policy: Policy, pub cert: CertSource,
                         pub admin_listen: SocketAddr, pub upstream_tls: UpstreamTls, pub limits: Limits }
impl ProxyConfig { pub fn from_toml(text: &str) -> Result<ProxyConfig, ConfigError>; pub fn warnings(&self) -> Vec<String> }
#[derive(thiserror::Error)] pub enum ConfigError { Invalid(String) }   // message names the key and the reason
```

TOML keys: `version = 1` (required), `listen`, `upstream`, `policy`, `cert`, `key`, `dev_cert`, `admin_listen`, `[upstream_tls] ca, pin`, `[limits] max_connections, handshake_timeout_secs, header_timeout_secs, upstream_timeout_secs, max_header_bytes, max_body_bytes, shutdown_grace_secs`. Unknown keys are errors.

- [ ] Tests: minimal file gets the defaults; every key round-trips; unknown key, wrong `version`, `cert` without `key`, both `cert` and `dev_cert`, neither, upstream with a path, `ftp://`, pin not `sha256:` + 64 hex, zero limits are each rejected with a message naming the key; `warnings()` reports plaintext upstream off loopback and a non-loopback admin address.
- [ ] Implement. Commit `feat: proxy configuration with strict validation`.

### Task 3: Listener TLS and policy

**Files:** `crates/qk-proxy/src/tls.rs`

**Produces:** `pub fn server_config(policy: Policy, cert: &CertSource) -> Result<Arc<rustls::ServerConfig>, TlsError>`; `pub fn key_file_warnings(path: &Path) -> Option<String>`; `pub fn certificate_expiry(cert: &CertSource) -> Option<i64>`.

- [ ] Tests, against a real `tokio_rustls` acceptor built from `server_config` and probed with `qk_scan::probe`:
  - `prefer`: browser-like offer negotiates `X25519MLKEM768`; classical-only offer connects; TLS 1.2 connects.
  - `require`: post-quantum offer connects; classical-only offer is `Rejected`; browser-like offer still gets the hybrid.
  - Mismatched certificate and key, missing file, empty PEM: `Err`, and the message contains no key bytes.
  - `Dev` produces a certificate valid for `localhost`.
  - A key file with mode 0644 yields a warning; 0600 does not.
- [ ] Implement with ALPN `h2`, `http/1.1`. If rustls does not pick the hybrid for a browser-like offer under `prefer`, fix the group order or selection until the test passes; do not weaken the test.
- [ ] Commit `feat: listener TLS configuration for prefer and require`.

### Task 4: Metrics and admin endpoint

**Files:** `crates/qk-proxy/src/{metrics.rs,admin.rs}`

**Produces:** `pub struct Metrics` with `handshake(group: &Group, tls: TlsVersion)`, `handshake_failure(reason: &str)`, `connection_opened()/closed()`, `connection_rejected()`, `upstream_error(kind: &str)`, `request()`, `render() -> String`, `snapshot() -> Snapshot { total, classical, failures }`. Metric names: `quantumkit_handshakes_total{group,tls,post_quantum}`, `quantumkit_handshake_failures_total{reason}`, `quantumkit_connections_active`, `quantumkit_connections_rejected_total`, `quantumkit_upstream_errors_total{kind}`, `quantumkit_requests_total`. `pub async fn serve_admin(listener, metrics, shutdown)`.

- [ ] Tests: counters render in Prometheus text with `# TYPE` lines and escaped label values; `/healthz` is 200 `ok`; `/metrics` returns the rendered text; any other path is 404; a request with a body or an oversized header is refused.
- [ ] Implement. Commit `feat: metrics and admin endpoint`.

### Task 5: Accept loop and forwarding

**Files:** `crates/qk-proxy/src/{server.rs,forward.rs,upstream.rs}`

**Produces:** `pub async fn start(config: ProxyConfig) -> Result<Running, StartError>`; `Running { pub addr, pub admin_addr }` with `metrics() -> Arc<Metrics>`, `upstream_leg() -> String`, `async shutdown(self)`.

- [ ] Tests (in-process plain HTTP upstream that echoes method, path, headers and body):
  - A GET and a POST with a body pass through unchanged over HTTP/1.1 and over HTTP/2.
  - The upstream sees `X-Forwarded-For`, `X-Forwarded-Proto: https`, `X-Forwarded-Host`, the original `Host`, and none of `Connection`, `Keep-Alive`, `TE`, `Upgrade`, `Proxy-Authorization`, nor a header named in `Connection`.
  - A 5 MiB streamed response arrives intact.
  - Upstream closed: 502. Upstream never answers: 504 within `upstream_timeout` + 1 s. Afterwards a request to a restored upstream succeeds.
  - `Content-Length` above `max_body_bytes`: 413 without contacting the upstream.
  - A client that connects and sends nothing is disconnected within `handshake_timeout` + 1 s; a client that completes TLS and sends no request is disconnected within `header_timeout` + 1 s.
  - With `max_connections = 2`, a third simultaneous connection is refused and counted, and works after one closes.
  - Metrics after one hybrid and one classical connection show both groups; under `require` a classical client increments `handshake_failures_total{reason="no_shared_group"}`.
- [ ] Implement. One JSON `connection` log event per completed handshake with `client`, `tls`, `group`, `post_quantum`, `policy`, `upstream`.
- [ ] Commit `feat: TLS-terminating reverse proxy with limits and accounting`.

### Task 6: Upstream TLS

**Files:** `crates/qk-proxy/src/{upstream.rs,pin.rs}`

**Produces:** `pub fn spki_pin(cert_der: &[u8]) -> Option<String>` (`sha256:<hex>`); the upstream client honours `UpstreamTls`; `upstream_leg()` strings: `plaintext on loopback`, `plaintext over the network`, `TLS <ver>, <group>, verified`, `TLS <ver>, <group>, pinned`, `TLS, not yet observed`.

- [ ] Tests (upstream = `qk_testpeer` HTTPS peer): self-signed upstream without options → 502 and `upstream_errors_total{kind="tls"}`; with `ca` = that certificate → 200 and leg `TLS 1.3, X25519MLKEM768, verified`; with the right pin → 200 and `pinned`; with a wrong pin → 502; classical-only upstream → leg names the classical group.
- [ ] Implement. The leg is observed by a real handshake at start and refreshed in the background every 60 s.
- [ ] Commit `feat: verified and pinned upstream TLS`.

### Task 7: Shutdown and reload

**Files:** `crates/qk-proxy/src/server.rs`

**Produces:** `Running::reload(&self, config: &ProxyConfig) -> Result<(), StartError>`; `shutdown` drains.

- [ ] Tests: a request in flight when `shutdown` is called completes; new connections are refused; `shutdown` returns within `shutdown_grace` even if a client hangs. Reload with a new certificate serves the new one to new connections; reload with a missing key file returns `Err` and new connections still get the old certificate; reload from `prefer` to `require` rejects classical clients afterwards.
- [ ] Implement. Commit `feat: graceful shutdown and validated reload`.

### Task 8: CLI: proxy and healthcheck

**Files:** `crates/quantumkit/src/{main.rs,logging.rs}`

**Produces:**

```text
quantumkit proxy [--config <PATH>] [--listen <ADDR>] [--to <URL>] [--cert <PATH> --key <PATH> | --dev-cert]
                 [--policy prefer|require] [--admin-listen <ADDR>] [--upstream-ca <PATH>] [--upstream-pin <PIN>]
quantumkit healthcheck [--admin <ADDR>]
```

Flags override the config file. SIGTERM and SIGINT shut down; SIGHUP reloads `--config`.

- [ ] Tests (binary as a subprocess): starts with `--dev-cert`, prints a `started` JSON event carrying the bound addresses, serves a request, exits 0 on SIGTERM; missing `--to`, bad config file, unreadable certificate exit 64 with the reason on stderr; `healthcheck` exits 0 against a running proxy and 1 against a closed port; SIGHUP with a broken config keeps serving.
- [ ] Implement. Commit `feat: quantumkit proxy and healthcheck commands`.

### Task 9: Doctor

**Files:** `crates/quantumkit/src/doctor.rs`

**Produces:** `quantumkit doctor [--config <PATH> | proxy flags]`. Checks, each printed as `OK`, `WARN` or `FAIL` with one plain sentence: crypto backend offers the post-quantum groups; configuration is valid; certificate and key load and match; certificate expiry (WARN under 14 days, FAIL when expired); key file permissions; upstream reachable, with its observed leg; for an untrusted `https` upstream, the pin to use; an upstream that cannot speak TLS 1.2 or 1.3 is named as such; if the listener answers, a scan of it in `scan` format; if the admin port answers, the share of classical connections and, when it is zero over at least 100 connections, that `require` would have turned nobody away.

- [ ] Tests: healthy setup exits 0 and prints the scan block with `YES`; expired certificate exits 1; self-signed https upstream prints a `sha256:` pin that then works with `--upstream-pin`; proxy not running is a WARN, not a FAIL.
- [ ] Implement. Commit `feat: quantumkit doctor`.

### Task 10: Packaging, fuzzing, interop and docs

**Files:** `deploy/docker/Dockerfile`, `.github/workflows/{ci,release}.yml`, `fuzz/`, `tests/interop/`, `README.md`

- [ ] Docker image: `HEALTHCHECK` using `quantumkit healthcheck`; documented `--admin-listen 0.0.0.0:9090` for scraping.
- [ ] Interop, in `tests/interop/run.sh`: the proxy binary in front of the Go peer, driven by `openssl s_client -groups X25519MLKEM768` (expects the hybrid) and by `curl --tls-max 1.2` (expects success under `prefer`, failure under `require`); `quantumkit scan` of the proxy reports `YES`.
- [ ] Fuzz targets `config_toml` (ProxyConfig::from_toml), `server_header` (parse_server_header) and `target` (Target::parse); each runs 60 s without a crash on nightly. If nightly cannot be installed, say so in the ledger and leave the targets building under `cargo check`.
- [ ] `release.yml`: on a version tag, build both static images and tarballs, write SHA-256 checksums and an SBOM, sign with cosign keyless. Not runnable locally; say so.
- [ ] README: proxy quick start, policies, what the proxy does not protect (it sees plaintext; the upstream leg is separate), doctor, exit codes.
- [ ] Static image rebuilt for both architectures and exercised: `proxy --dev-cert` in the container, scanned from the host.
- [ ] Commit `feat: packaging, fuzz targets and proxy interop`.
