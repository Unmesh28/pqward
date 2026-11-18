# QuantumKit v0.4 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let two QuantumKit instances authenticate each other with post-quantum (ML-DSA) certificates from a private certificate authority, package the proxy for Kubernetes, and combine QuantumKit's inventory with one made from source code.

**Architecture:** A `pki` command makes a small private authority and issues ML-DSA-65 certificates with `rcgen` on aws-lc-rs. The proxy gains two settings: an inbound listener can require client certificates from an authority, and the upstream leg can present one. With both, a connection between an outbound and an inbound QuantumKit is post-quantum in key exchange and in authentication. A Helm chart deploys the inbound proxy. `cbom merge` joins CycloneDX 1.6 documents, so an inventory made by a source-code scanner such as CBOMkit can be combined with the one `scan --cbom` makes.

**Tech Stack:** as before, plus `time` (certificate validity) and Helm for the chart.

**Spec:** `docs/superpowers/specs/2026-11-18-quantumkit-design.md`, roadmap row v0.4. The spec gives this release one line; the design choices below are the implementer's.

**Execution:** native, no check-ins, as the owner asked.

## Global Constraints

- Everything in earlier plans' Global Constraints still holds.
- Certificates made by `pki` use ML-DSA-65 for the authority and for every certificate it issues. The authority is valid for ten years and may sign end-entity certificates only (path length 0). Issued certificates are valid for 90 days unless `--days` says otherwise (1 to 825), carry the names given, and are marked for server use, client use, or both.
- `pki` never overwrites a file and writes private keys with mode 0600. There is no revocation in this release, and the documentation says so.
- An inbound listener with `client_ca` set completes no request for a client without a certificate issued by that authority. The failure is counted as `handshake_failures_total{reason="client_cert"}`.
- `client_ca` is an inbound setting; `client_cert` and `client_key` belong to the upstream leg, need each other, and need an `https://` upstream. Anything else is a configuration error.
- A verified client's certificate subject is logged with the connection, printable ASCII only, at most 128 characters.
- `cbom merge` accepts CycloneDX 1.6 JSON only, at most 64 MiB per file, and its output validates against the CycloneDX 1.6 schema. A component reference used by two inputs for different content is an error, not a silent choice.
- The Helm chart runs the container as non-root with a read-only root filesystem and no added capabilities, and its rendered configuration is accepted by `quantumkit`.

## Review Focus

1. A client with no certificate, an expired one, or one from a different authority reaches an inbound proxy that requires client certificates: no request is forwarded. Test in Task 2.
2. A client certificate that is valid but marked for server use only: refused. Test in Task 2.
3. `pki issue` run twice with the same output name: refuses, and the first certificate still works. Test in Task 1.
4. `cbom merge` given a file that is not CycloneDX, is another version, or is 70 MiB: a clear error and no output. Test in Task 4.
5. The chart rendered with client certificates and with outbound mode: the configuration it produces is one `quantumkit` accepts. Test in Task 3.

---

### Task 1: `pki init` and `pki issue`

**Files:** `crates/quantumkit/src/{main.rs,pki_cmd.rs}`, `crates/quantumkit/tests/pki_cli.rs`

**Produces:** `quantumkit pki init --dir <DIR> [--name <TEXT>]` writing `ca.pem` and `ca.key`; `quantumkit pki issue --dir <DIR> --name <NAME>... --out <PREFIX> [--server] [--client] [--days <N>]` writing `<PREFIX>.pem` and `<PREFIX>.key` (server use unless only `--client` is given).

- [ ] Tests first: the authority and an issued certificate are ML-DSA-65 (checked with `qk_scan::inspect` and with OpenSSL when it has ML-DSA); a rustls server using the issued certificate is trusted by a client that trusts the authority, for the issued names only; never overwrites; private keys are mode 0600; `--days 0` and `--days 900` are usage errors; a missing or foreign authority is a clear error.
- [ ] Implement. Commit `feat: private post-quantum certificate authority`.

### Task 2: Client certificates on both legs

**Files:** `crates/qk-proxy/src/{config,tls,upstream,server,lib}.rs`, `crates/quantumkit/src/{flags,doctor}.rs`, `crates/qk-proxy/tests/mtls.rs`

**Produces:** TOML `client_ca`, `[upstream_tls] client_cert`, `client_key`; flags `--client-ca`, `--upstream-client-cert`, `--upstream-client-key`; `ProxyConfig.client_ca`, `UpstreamTls.client_cert`, `UpstreamTls.client_key`; log field `client_cert`.

- [ ] Tests first: Review Focus 1 and 2; a client with a certificate from the authority is served, over a post-quantum key exchange; a scan of the listener reports the certificate chain as post-quantum; an outbound proxy with a client certificate reaches an upstream that requires one, and gets 502 without; the configuration errors in Global Constraints; reload picks up a new authority; `doctor` says client certificates are required.
- [ ] Implement. Commit `feat: post-quantum client certificates between QuantumKit instances`.

### Task 3: Helm chart

**Files:** `deploy/helm/quantumkit/{Chart.yaml,values.yaml,templates/*}`, `tests/helm/run.sh`

- [ ] `tests/helm/run.sh` first: `helm lint`; render with default values, with client certificates, and in outbound mode; in each, the rendered `proxy.toml` is accepted by `quantumkit doctor --config` ("configuration is valid"), the pod runs as non-root with a read-only root filesystem, and health probes use `quantumkit healthcheck`.
- [ ] Write the chart. Commit `feat: Helm chart`.

### Task 4: `cbom merge`

**Files:** `crates/quantumkit/src/{cbom.rs,main.rs}`, `crates/quantumkit/tests/cbom_merge.rs`

**Produces:** `quantumkit cbom merge <FILE>... [--out <FILE>]`.

- [ ] Tests first: two QuantumKit inventories merge into one valid document with shared algorithms once; an inventory in the shape a source-code scanner produces (components with `evidence.occurrences`) merges with a network one and keeps its evidence; Review Focus 4; conflicting content under one reference is an error naming the reference.
- [ ] Implement. Commit `feat: merge cryptographic inventories`.

### Task 5: Interop, docs, release housekeeping

- [ ] Interop: an outbound QuantumKit container reaches an inbound one that requires client certificates, both using certificates from `pki`; OpenSSL connects with an ML-DSA client certificate and is refused without one; `scan` reports the inbound listener as YES on both questions.
- [ ] README: private certificates, the chart, merging inventories, including what is not there (revocation, rotation). `docs/` note on combining with CBOMkit.
- [ ] Version 0.4.0; fmt, clippy, tests, guard, deny, audit, fuzz for changed parsers, both static images. Commit `feat: v0.4 interop and docs`.
