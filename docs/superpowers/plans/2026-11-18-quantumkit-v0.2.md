# QuantumKit v0.2 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add outbound ("sidecar") mode and WebSocket pass-through to the proxy, SSH endpoint scanning, and a CycloneDX cryptographic inventory (CBOM) export.

**Architecture:** Outbound mode reuses the proxy's accept loop and forwarder with the legs swapped: plain HTTP in on loopback, verified TLS out under the policy. Upstream TLS connections are observed by a connector wrapper so every one is counted and logged. WebSocket upgrades are tunnelled byte for byte after a 101. SSH scanning reads the server's key-exchange offer, which SSH sends in the clear before any cryptography. The CBOM is a pure function of the scan report, validated in tests against the official CycloneDX 1.6 schema.

**Tech Stack:** as v0.1b, plus `tower-service` (connector wrapper) and, for tests only, `jsonschema`.

**Spec:** `docs/superpowers/specs/2026-11-18-quantumkit-design.md`, roadmap row v0.2. The spec gives this release one line; every design choice below is the implementer's call and is recorded as such in the ledger.

**Execution:** native. The owner asked for everything to be built and verified without check-ins.

**Not in this plan:** the Homebrew tap. It needs a published release and a repository to host the tap, which are the owner's to create.

## Global Constraints

- Everything in the v0.1a and v0.1b plans' Global Constraints still holds.
- Outbound mode listens for plain HTTP, so it may only listen on a loopback address. Any other address is a configuration error.
- Outbound mode needs an `https://` upstream and takes no certificate. `require` in outbound mode offers post-quantum groups and TLS 1.3 only to the upstream, so no classical connection can be made.
- In outbound mode the proxy sets `Host` to the upstream's and adds no `X-Forwarded-*`, `X-Real-IP` or `Forwarded` header: the remote service must not learn about the local application.
- Every upstream TLS connection is counted in `quantumkit_upstream_handshakes_total{group,tls,post_quantum}` and logged as an `upstream_connection` event.
- A WebSocket tunnel keeps its connection slot and its in-flight permit until it closes. It is closed after `tunnel_idle_timeout_secs` (default 300) without a byte in either direction, and at shutdown.
- SSH scanning sends only its identification line. It reads at most 20 pre-banner lines of 255 bytes and one packet of at most 256 KiB, under the scan timeout.
- SSH post-quantum key exchanges: `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`.
- In SSH the client's preference order decides the key exchange. An SSH target is "protected" when the server offers a post-quantum key exchange, and the report says "offered", not "negotiated".
- The CBOM declares `specVersion` 1.6 and validates against the CycloneDX 1.6 JSON schema in a test.
- JSON report `schema_version` stays 1: fields are only added.

## Review Focus

1. Outbound `require` against an upstream with no post-quantum key exchange: the application gets 502 with a reason, never a silently classical connection. Test in Task 1.
2. An application that sends its own `X-Forwarded-For` or `Authorization` through the outbound proxy: both pass through unchanged, and `Host` is the upstream's. Test in Task 1.
3. A WebSocket that goes quiet, or whose client vanishes: the tunnel closes and the slot comes back. Test in Task 2.
4. An SSH port that is slow, sends garbage, or claims a 4 GiB packet: "could not be assessed" within the timeout, no large allocation. Test in Task 3.
5. A scan of an unreachable host with `--cbom`: a valid, empty inventory and the same exit code as without it. Test in Task 4.

---

### Task 1: Outbound mode

**Files:** `crates/qk-proxy/src/{config,server,forward,upstream,metrics,lib}.rs`, new `crates/qk-proxy/src/connector.rs`, `crates/quantumkit/src/{flags,proxy_cmd,doctor}.rs`, tests `crates/qk-proxy/tests/outbound.rs`

**Produces:** `Mode { Inbound, Outbound }`; `ProxyConfig.mode`; `CertSource::None`; TOML key `mode`; flag `--outbound`; `Metrics::upstream_handshake(group, tls)`; `Snapshot.upstream_total`, `Snapshot.upstream_classical`.

- [ ] Tests first: plain HTTP in, hybrid TLS out, 200; `Host` is the upstream's and no forwarding header is added while the application's own headers pass; `require` with a classical-only upstream is 502 and counted; `prefer` with a classical-only upstream is 200 and counted as classical; non-loopback listen, a certificate, or an `http://` upstream are configuration errors; `doctor` in outbound mode reports the upstream leg and fails under `require` when the upstream has no post-quantum key exchange.
- [ ] Implement. Commit `feat: outbound mode for applications that cannot make post-quantum connections themselves`.

### Task 2: WebSocket pass-through

**Files:** `crates/qk-proxy/src/{forward,server,config,metrics}.rs`, new `crates/qk-proxy/src/tunnel.rs`, tests `crates/qk-proxy/tests/websocket.rs`

**Produces:** limit `tunnel_idle_timeout_secs` (default 300); gauge `quantumkit_tunnels_active`.

- [ ] Tests first: an upgrade request reaches the upstream with `Upgrade` and `Connection: upgrade`; after 101, bytes flow both ways unchanged; an upstream that answers 200 instead is relayed as an ordinary response; a quiet tunnel is closed at the idle limit; `connections_active` is 1 while the tunnel lives and 0 after; shutdown closes tunnels.
- [ ] Implement. Commit `feat: WebSocket pass-through`.

### Task 3: SSH endpoint scan

**Files:** new `crates/qk-scan/src/ssh.rs`, `crates/qk-scan/src/{target,scan,fix,lib}.rs`, `crates/qk-core/src/report.rs`, `crates/quantumkit/src/render.rs`, tests `crates/qk-scan/tests/ssh.rs`

**Produces:** `Protocol { Tls, Ssh }`; `Target.protocol`; targets written `ssh://host[:port]` (default port 22); `TargetReport.protocol`; `TargetReport.ssh_kex: Option<Finding<Vec<String>>>`.

- [ ] Tests first (in-process fake SSH server): post-quantum key exchange offered → protected, named, "offered"; classical only → not protected with the OpenSSH fix; pre-banner lines are skipped; garbage, a TLS server, a 4 GiB packet length, a truncated packet and a silent server are each "could not be assessed" within the timeout; text output for each.
- [ ] Implement. Commit `feat: SSH endpoint scanning`.

### Task 4: CBOM export

**Files:** new `crates/quantumkit/src/cbom.rs`, `crates/quantumkit/src/main.rs`, `crates/qk-core/src/{lib,time}.rs`, tests `crates/quantumkit/tests/cbom.rs`, fixture `crates/quantumkit/tests/fixtures/bom-1.6.schema.json`

**Produces:** `quantumkit scan --cbom` (conflicts with `--json`), printing CycloneDX 1.6 JSON: one `cryptographic-asset` protocol component per assessed target, algorithm components shared between targets, a certificate component where one was seen, and `dependencies` linking them.

- [ ] Tests first: output for protected, not-protected, ML-DSA, SSH and unreachable targets validates against the schema; algorithm components are not duplicated; post-quantum algorithms carry their NIST category; the exit code is unchanged by `--cbom`.
- [ ] Implement. Commit `feat: CycloneDX cryptographic inventory export`.

### Task 5: Interop, fuzzing and docs

- [ ] Interop: a real OpenSSH server is scanned as protected; the packaged image in outbound mode, sharing a network namespace with a curl client as a sidecar would, reaches Caddy over hybrid TLS.
- [ ] Fuzz target `ssh_kexinit`; 60 s without a crash.
- [ ] README: outbound mode, WebSockets, SSH scanning, the inventory export.
- [ ] Full checks: fmt, clippy, tests, guard, cargo deny, cargo audit, both static images. Commit `feat: v0.2 interop, fuzzing and docs`.
