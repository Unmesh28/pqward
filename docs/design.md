# pqward design

Date: 2026-11-18
Status: built through version 0.5 (section 6 lists what each version added). Not yet independently reviewed.
Supersedes: an earlier blueprint (Rust core + Go CLI, gateway-first)

## 1. Intent

A team with no cryptography knowledge should be able to run one small tool and get three things:

1. **See** where their systems are exposed to a future quantum computer, in plain language.
2. **Fix** the exposure that can be fixed today, without changing application code.
3. **Prove** the fix worked, by observing what was actually negotiated, not what was configured.

pqward never invents cryptography. It packages standardized algorithms and maintained implementations behind safe defaults.

### Who it is for

Developers and operators at companies that have no cryptographer on staff. They know what HTTPS is. They do not know what a KEM is and should not have to.

### What "protected against a quantum computer" really covers

No single tool makes "any system" safe. The exposure splits into four areas, and they are at very different stages:

| Area | Quantum risk | State of the fix in November 2026 | pqward |
|---|---|---|---|
| Data in transit (TLS key exchange) | High, and it applies to traffic recorded today | Solved and standardized (RFC 10024). On by default in current browsers, OpenSSL 3.5+, Go 1.24+, Node 22.20+/24.5+, rustls, Caddy, nginx, Traefik | v0.1: scan + proxy |
| Data at rest and app-level encryption (files, messages, backups encrypted to a public key) | High for long-lived data | Algorithms standardized (ML-KEM). The packaging standard (post-quantum HPKE) is still an IETF draft | v0.3: seal/open library |
| Signatures and identity (certificates, code signing, tokens) | Only matters once a quantum computer exists; nothing recorded today is affected | Algorithms standardized (ML-DSA). Usable in private PKI now. Public web certificates are waiting on Merkle Tree Certificates, expected 2027 | v0.3: sign/verify; v0.4: private-PKI mTLS |
| Symmetric encryption and hashing (AES, SHA-2) | Low | AES-256 and SHA-384 are already adequate | Scan reports AES-128 as informational only |

Things pqward cannot fix, and must say so: traffic already recorded by an attacker, cryptography inside third-party SaaS, public web certificates (a browser and CA ecosystem matter), and devices with hard-coded RSA or ECC.

## 2. Goals, non-goals, anti-goals

### Goals

- One static binary, no account, no cloud service, no daemon required for scanning.
- First useful result in under five minutes: `pqward scan yourdomain.com`.
- Every claim in the output is labeled as observed or inferred.
- Works on Linux x86-64 and ARM64 from the first release; macOS ARM64 for development.
- A failed or partial protection is reported as such. Key exchange being hybrid while the certificate is still RSA is "protected against recorded-traffic decryption, not yet against future impersonation", not "quantum-safe".

### Non-goals for v0.1

- Dashboard, SaaS control plane, billing, fleet management.
- Certificate authority, ACME client, HSM or KMS integration.
- Post-quantum certificates on the public web.
- Language SDKs (v0.3).
- Windows, Kubernetes operator, Helm chart.
- Plugin system or external connector protocol.
- Scanning source code, databases or binaries for cryptography.
- FIPS validation claims.

### Anti-goals (these make the product a failure even if it works)

- Reporting "quantum-safe" when the evidence does not support it.
- Silently falling back to classical cryptography.
- Taking down production traffic with the default settings.
- A home-made hybrid combiner, envelope format or protocol.
- Needing a cryptographer to install or read the output.

## 3. Approaches considered

**A. Gateway-first (the original blueprint).** The reverse proxy is the product; scanning and SDKs follow. Trade-off: hybrid TLS termination is now a default feature of Caddy 2.10+, nginx on OpenSSL 3.5+, Traefik 3.4.2+ and Linkerd 2.19. A company that can run any of those gets the proxy's core benefit for free. pqward would be competing with mature proxies on their home ground while offering the non-expert nothing they could not get from a one-line Caddy config.

**B. Scan-first, then fix, then SDK (chosen).** The entry point is a scanner that tells a non-expert what is exposed and what to do about each item. The proxy exists for the cases the scan turns up that cannot be upgraded in place (old Java, old OpenSSL, appliances, vendored apps). The SDK follows once the post-quantum HPKE standard settles. Trade-off: the scanner is less technically impressive than a proxy, and v0.1 only sees TLS endpoints.

**C. SDK-first.** Lead with `seal`/`open`/`sign`/`verify` libraries for Node and Python. Trade-off: the standard this should be built on (draft-ietf-hpke-pq, X-Wing) is not yet an RFC, so the wire format would be provisional from day one. Node 24.5+ and Python `cryptography` 48+ already ship the raw algorithms. It also asks the non-expert to change application code first, which is the opposite of plug-and-play.

**Choice: B.** It is the only ordering where the first thing a non-expert does requires no decisions and no changes, and it avoids building the part that the ecosystem already gives away. A is kept as the second step, C as the third. This was my call; the user asked for a recommendation rather than choosing.

## 4. Stack

All of these are my calls.

| Layer | Choice | Why |
|---|---|---|
| Language | Rust, for everything | Memory safety without a garbage collector; embeds cleanly into Node and Python later; one toolchain |
| CLI | Rust (`clap`), same binary as the proxy | The original plan's Go CLI needs a second toolchain and a local control socket that must itself be secured. One binary removes both |
| Crypto backend | `aws-lc-rs` only | Built on AWS-LC, whose ML-KEM is in a FIPS 140-3 validated module and whose ML-KEM and ML-DSA code is imported from the formally verified mlkem-native and mldsa-native projects. It is rustls's default provider |
| TLS | `rustls` 0.23.46 or later, `tokio-rustls` | X25519MLKEM768 on by default since 0.23.27; ML-DSA certificates on by default since 0.23.44; exposes the negotiated group |
| Async and HTTP | `tokio`, `hyper` 1.x, `hyper-util` | Standard, well maintained |
| Config | TOML via `serde` + `toml` | `serde_yaml` is unmaintained. Config file is optional; flags cover the common case |
| Logging | `tracing` with JSON output | Structured, redaction-friendly |
| Certificate inspection | `x509-parser` | Read key type and signature algorithm for the scan report |
| Dev certificates | `rcgen` | `--dev-cert` for local trials only |

### Rejected

- **C or C++.** Memory-safety bugs are the dominant vulnerability class in cryptographic software. Nothing here needs them.
- **Go for everything.** A real alternative: Go 1.24+ has hybrid TLS in the standard library, 1.27 adds ML-DSA, and cross-compiling is trivial. Rejected because the long-term asset is a core that embeds into Node, Python and Java processes, and Go is poor at that.
- **RustCrypto `ml-kem` / `ml-dsa` as a provider.** `ml-dsa` had three security advisories in 2026 (CVE-2026-22705, CVE-2026-24850, and a `use_hint` bug), is pre-1.0 and has no independent audit. Not suitable as a default.
- **Three pluggable providers (RustCrypto, AWS-LC, OpenSSL).** Triples the test matrix for no user benefit. A provider abstraction is added only when a second backend is actually needed. The likely second backend is `libcrux` (formally verified, pure Rust, used by OpenSSH and Signal), for targets where a C toolchain is unwanted.
- **liboqs / oqs-provider in the product.** Their own documentation says not for production. Useful as an interoperability test peer only.
- **17 crates.** v0.1 is four.

### Worth studying, not depending on

- `linkerd2-proxy`: a production Rust proxy on rustls + AWS-LC with hybrid key exchange on by default. Closest architectural reference.
- `rpxy`, Cloudflare `pingora`: Rust reverse-proxy structure, limits, graceful reload.
- Caddy and Go `crypto/tls`: how to make secure defaults invisible.
- `testssl.sh`, `sslyze`: scanner output that non-experts can act on.
- PQCA CBOMkit, CycloneDX 1.6: cryptographic inventory format.
- Google Tink, `age`: high-level APIs that are hard to misuse.
- Cryspen `hpke-rs` and `libcrux`: candidate base for the v0.3 envelope.

## 5. What gets built

### Workspace

```text
pqward/
├── Cargo.toml              workspace
├── crates/
│   ├── pqward-core/            policy types, TLS config construction, report types
│   ├── pqward-scan/            TLS probing and grading
│   ├── pqward-proxy/           reverse proxy
│   └── pqward/         the binary: scan, proxy, doctor
├── tests/interop/          peers in containers: Go, OpenSSL 3.5, Caddy, nginx
├── fuzz/
├── deploy/docker/
└── docs/
```

### 5.1 `pqward scan`

```text
$ pqward scan shop.example.com api.example.com:8443

shop.example.com:443
  Recorded-traffic protection   YES   hybrid key exchange X25519MLKEM768 (observed)
  Future-impersonation safety   NOT YET   certificate is ECDSA P-256 (observed)
                                Nothing to do: public certificate authorities do not issue
                                post-quantum certificates yet.

api.example.com:8443
  Recorded-traffic protection   NO    server only accepts X25519 (observed)
  Server software               nginx (inferred from Server header)
  Fix                           Upgrade to nginx built with OpenSSL 3.5 or later,
                                or run: pqward proxy --to api.example.com:8443
  TLS version                   1.2 only: hybrid key exchange needs TLS 1.3
```

Behavior:

- Targets are hostnames or `host:port`, given as arguments or in a file. v0.1 does not sweep address ranges.
- "Post-quantum group" means any standardized post-quantum key exchange the crypto backend supports: the three RFC 10024 hybrids (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) and standalone ML-KEM groups. The report names which one was negotiated. The spike confirms the exact list the backend offers. (My call.)
- "Protected" describes what a client offering what current browsers offer actually gets. A server that supports a post-quantum group but chooses a classical one for such a client is "not protected", with the fix "put the post-quantum group first". A server that accepts only post-quantum groups is protected. (Added after the v0.1a review found the first version graded such a server YES.)
- "Not protected" needs an observed TLS refusal. A probe that is cut off without a TLS reply, or probes that disagree with each other, give "could not be assessed".
- All three handshakes for a target go to one resolved address, which the JSON report names.
- "Future-impersonation safety" is YES only when the leaf key and every signature in the presented chain are post-quantum.
- Per target, up to three handshakes: (1) offer only post-quantum groups, to learn whether one is supported; (2) offer the default set, to learn what the server prefers; (3) offer classical groups only, to learn whether classical is still accepted. Record TLS version and negotiated group from each.
- Each target ends in one of three states: protected, not protected, or could not be assessed (unreachable, TLS 1.1 or older, or a post-quantum handshake that times out while classical succeeds).
- Read the leaf certificate's key type and signature algorithm. A scan must still complete against an invalid certificate and report the validation failure as a finding, so the scan path uses a recording verifier. That verifier is never reachable from the proxy.
- Every line is tagged observed or inferred. Server-software guesses are always inferred.
- Output: human text (default) and `--json` with a versioned schema. Exit codes, so it can gate CI: 0 when every target is protected; 1 when any target is not protected; 2 when none is unprotected but at least one could not be assessed. (My call.)
- Servers that speak only TLS 1.1 or older are reported as "too old to assess; upgrade TLS first".

### 5.2 `pqward proxy`

```text
$ pqward proxy --listen 0.0.0.0:8443 --to http://127.0.0.1:3000 \
    --cert fullchain.pem --key privkey.pem
```

- Terminates TLS from clients, forwards HTTP/1.1 to one upstream over plaintext or TLS. HTTP/2 is accepted from clients via ALPN.
- Two policies:
  - `prefer` (default): TLS 1.3 with post-quantum groups offered first; classical TLS 1.3 and TLS 1.2 clients still connect; each classical connection is logged and counted.
  - `require`: TLS 1.3 only, post-quantum groups only; other clients fail the handshake. No fallback path exists in this mode.
- Failed handshakes are counted too, by reason where it can be told, so an operator in `require` mode can see who is being turned away.
- Accepting TLS 1.2 in `prefer` is my call: putting the proxy in front of a service must not cut off clients that connect today.
- Default is `prefer` because `require` on day one would cut off older clients (Java before 27, older curl and mobile apps) and cause an outage for a user who cannot diagnose it. The proxy reports the share of classical connections so the operator can decide when to switch. (My call. The original plan defaulted to fail-closed.)
- Per-connection JSON log line: negotiated group, TLS version, policy decision, upstream leg type. Never key material.
- The upstream leg is reported separately and honestly: "upstream: plaintext on loopback", "upstream: TLS 1.3, X25519MLKEM768, verified", "upstream: TLS, classical, pinned", and so on.
- Upstream certificate checking (my call): verified against system roots by default; `--upstream-ca` for a private CA; `--upstream-pin` to pin the public key of an upstream whose certificate will never validate (self-signed appliances). There is no skip-verification option, because "upstream: TLS" would then overstate what is protected.
- Limit to state in the docs: rustls speaks TLS 1.2 and 1.3 with modern cipher suites only. An upstream stuck on TLS 1.0/1.1, RSA key exchange or CBC suites can only be reached over plaintext, which is acceptable only on the same host. `doctor` detects this case and says so.
- Standard proxy hygiene: hop-by-hop header stripping, `Forwarded`/`X-Forwarded-*`, header and body size limits, timeouts, connection cap, graceful shutdown.
- Health and metrics on a separate port: `/healthz`, and `/metrics` in Prometheus text format with handshakes counted by negotiated group. It binds to loopback by default; `--admin-listen` overrides that with a startup warning, which is what the Docker image documents. A `pqward healthcheck` subcommand covers container health probes without exposing the port. (My call.)
- Certificates are supplied by the operator. `--dev-cert` generates a self-signed one for local trials and prints a warning.
- Optional TOML config for everything the flags cover.

### 5.3 `pqward doctor`

Checks the binary's own crypto capabilities, validates config, checks certificate expiry and key permissions, then scans its own listener and reports the result in the same format as `scan`.

### Known deployment hazard to surface

A hybrid ClientHello carries a 1,216-byte key share and no longer fits in one network packet. A small number of old middleboxes and load balancers mishandle that. `scan` and `doctor` should recognise the symptom (hybrid handshake times out, classical succeeds) and name it.

### 5.4 Where the product innovates

The project owner asked for the implementation to be innovative and very robust. Innovation is confined to the product; the cryptography stays entirely standard.

- **Two plain questions instead of a cipher list.** Every target is graded on "can traffic recorded today be decrypted later?" and "can someone impersonate this later?", each with what to do about it.
- **Evidence labels.** Each finding says whether it was observed in a handshake or inferred, so the report can be trusted by someone who cannot check it.
- **Fix recipes.** Where the server software can be identified, the report gives the specific change, not a general recommendation.
- **Guided enforcement.** The proxy starts in `prefer`, measures who still connects classically, and tells the operator when `require` would turn nobody away.
- **Proof after the fix.** `doctor` and `scan` re-test with real handshakes, so "fixed" means observed, not configured.
- **Named, versioned profiles instead of algorithm choices.** Users pick a policy (`prefer`, `require`), never an algorithm. When standards move (a new backup algorithm, a deprecated group), a new release changes what the policy means and `doctor` reports that the installed version is behind.
- **Hazard detection.** The oversized-ClientHello middlebox failure is recognised and named rather than shown as a timeout.

### 5.5 Robustness requirements

These apply from v0.1 and are release blockers.

- The proxy refuses to start with a configuration it cannot fully honour; capabilities are checked at startup, not at first connection.
- `require` has no code path that completes a classical handshake.
- Configuration reload validates the new configuration first and keeps the old one on failure.
- Every network operation has a timeout and every buffer a limit: handshake time, header size, body size, idle time, concurrent connections.
- A fault in one connection cannot take down the process. No `unsafe` in pqward's own crates; no `unwrap` or `expect` on the request path.
- Private keys are never logged or included in `Debug` output; key file permissions are checked at startup.
- Shutdown drains in-flight requests.
- A sustained-load soak test and an upstream-flapping test are part of the release checklist.
- The JSON output and the config format are versioned; a breaking change needs a major version.

## 6. Roadmap

Durations are rough planning guesses for one or two engineers, not commitments.

| Step | Contents | Rough size |
|---|---|---|
| Spike | rustls client reads negotiated group from public hybrid endpoints and from Go and OpenSSL 3.5 peers; static builds of an `aws-lc-rs` binary for Linux x86-64 and ARM64 (musl) | 1 week |
| v0.1a | `scan` with text and JSON output, interop test peers in CI | 3 weeks |
| v0.1b | `proxy` (inbound), `doctor`, Docker image, signed release binaries with checksums | 4 weeks |
| v0.2 | Outbound "sidecar" mode (app speaks plain HTTP to localhost, pqward makes the hybrid connection out); WebSocket pass-through; CycloneDX CBOM export; SSH endpoint scan; Homebrew tap | |
| v0.3 | `seal`/`open` on HPKE with a hybrid KEM, `sign`/`verify` with ML-DSA-65; Node (`napi-rs`) and Python (`PyO3`) bindings; published wire format and cross-language test vectors | |
| v0.4 | ML-DSA mutual TLS between pqward instances on a private PKI; Helm chart; source-code inventory, probably by integrating CBOMkit | |
| v0.5 | `ask`: an optional helper that turns a plain sentence into one of pqward's own commands, for people who do not know the commands. See 6.1 | |
| Before any "production-ready" claim | Independent security review of the proxy and the envelope | |

### 6.1 The helper (`ask`), added 2026-11-19 at the owner's request

**What the owner asked for.** "We will add it as a helper if a user wants it… being the front door for people who don't know the commands. That is where we'll use it, not for deciding whether it is safe or not." The owner named small on-device models such as Needle (Cactus Compute) as the kind of model meant.

**What it is.** `pqward ask "check whether shop.example.com is protected"` hands the sentence to a small language model that the user has chosen to install, receives the name of one action and its arguments, shows the exact command that corresponds to it, and runs it only after the person says yes. Every verdict still comes from the command, which works exactly as if it had been typed.

**Approaches considered.**

- *Link a model runtime into the binary.* Rejected: it would put a prebuilt third-party engine and tens of megabytes of weights inside a security tool that is meant to stay small, static and auditable, and would make the helper impossible to leave out.
- *Call a cloud model.* Rejected as the default: server names would leave the company.
- *Run a separate assistant program that the user installs (chosen).* pqward starts the program the user names, gives it the sentence and the list of actions, and reads back one action. The model runs in its own process and sees nothing but the sentence. pqward without an assistant is unchanged. The flags it passes (`--model`, `--tools`, `--prompt`) are the ones the Cactus runner for Needle documents, so that runner can be named directly; any other model needs a small wrapper that accepts the same flags.

**Rules, all enforced by pqward and none by the model.**

- The model chooses among at most five fixed actions and fills in their arguments. It cannot name a command, a flag or a file that is not in that list. (Five is also what Needle handles without retrieval.)
- Every address, name, number and path in the suggestion must appear in what the person typed. A suggestion that mentions anything else is refused. A model cannot invent a target.
- The suggestion is turned into an ordinary command line and parsed by the same parser as a typed command.
- The person is shown the exact command and a fixed description of what it does, and must answer yes. `--yes` skips the question only for actions that change nothing (scan, doctor).
- No text written by the model is shown as if pqward had said it, and no output of a scan is given to the model. This release does not use a model to explain results: that would let a scanned server put words in the model's mouth.
- The assistant program is given a time limit and a limit on its output, and is never run through a shell.

**Not in this release.** Explaining reports; conversation; more than one command per request; inventory and SDK commands; a bundled model or an installer for one.

**Left to verify.** The behaviour of a real model against these five actions. Until someone has run Needle against them, the documentation says the assistant interface follows Cactus's published documentation and has not been tried with the real runner.

The spike comes first because its two questions (can we observe the negotiated group reliably, and can we ship one static binary on both architectures with a C-based crypto backend) would change the stack if the answer to either is no.

No `curl | sh` installer until releases are signed and the script is reviewed.

## 7. Testing

- **Interop, in CI:** pqward scan and proxy against Go 1.24+ `crypto/tls`, OpenSSL 3.5 `s_server`/`s_client`, Caddy 2.10+, nginx on OpenSSL 3.5. Public endpoints are smoke tests only and never gate CI.
- **Policy:** `require` rejects a classical-only client; `prefer` accepts it and logs it; no configuration produces an unlogged classical connection.
- **Scan truthfulness:** servers configured classical-only, hybrid-only, TLS 1.2-only, expired certificate, and "hybrid handshake dropped" each produce the expected finding.
- **Proxy correctness:** large and streamed bodies, slow clients, upstream down, header limits, shutdown under load.
- **Fuzzing:** config parser and the HTTP forwarding path.
- **Supply chain:** pinned dependencies, `cargo-audit` and `cargo-deny` in CI, SBOM per release.
- No benchmark numbers are published without method and hardware.

## 8. Carried over from the original blueprint unchanged

- No invented algorithms, combiners or protocols.
- No silent downgrade; the negotiated group is always recorded.
- A proxy sees plaintext at its termination point and its two legs are assessed separately.
- Local-first; no account.
- Algorithm standardization, implementation review and FIPS 140-3 module validation are three different claims.
- Apache-2.0, subject to dependency licence review.
- Release signing, checksums, SBOM and a vulnerability disclosure policy are release blockers.

## 9. Left to the builder

- Crate-internal module layout, exact flag names, report wording.
- Cross-compilation toolchain for static musl builds.
- Which scan handshakes can be merged to reduce connections per target.
- HPKE crate and KEM identifier for v0.3, decided when that work starts, against the then-current state of draft-ietf-hpke-pq and X-Wing.

## 10. To verify at build time

These were true or reported as of this document's date but were not confirmed from primary sources:

- Whether `aws-lc-rs` exposes ML-DSA as a stable API or still behind its `unstable` feature (matters for v0.3, not v0.1).
- NIST IR 8547 final (reported published 27 October 2026): RSA and ECC deprecated after 2030, disallowed after 2035. Check the NIST text before quoting it in user-facing docs.
- Whether `hpke-rs` supports the X-Wing KEM at the draft revision current when v0.3 starts.

## 11. Open, for the project owner

- The project was first called QuantumKit. It was renamed pqward on 2026-11-19, before anything was published, because that name collided with an existing GitHub organisation. pqward was free on crates.io, npm, PyPI and GitHub on that date. No trademark search has been done.

## References

- RFC 10024, PQ/T hybrid key agreement for TLS 1.3: https://www.rfc-editor.org/rfc/rfc10024
- FIPS 203 / 204 / 205: https://csrc.nist.gov/pubs/fips/203/final , https://csrc.nist.gov/pubs/fips/204/final , https://csrc.nist.gov/pubs/fips/205/final
- Cloudflare PQC support matrix: https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/
- rustls releases: https://github.com/rustls/rustls/releases
- AWS-LC FIPS 3.0 and ML-KEM: https://aws.amazon.com/blogs/security/aws-lc-fips-3-0-first-cryptographic-library-to-include-ml-kem-in-fips-140-3-validation
- RustCrypto `ml-dsa` advisories: https://advisories.gitlab.com/pkg/cargo/ml-dsa/
- draft-ietf-hpke-pq: https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/
- X-Wing KEM draft: https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem
- Let's Encrypt on post-quantum certificates: https://letsencrypt.org/2026/06/03/pq-certs.html
- Linkerd 2.19 post-quantum announcement: https://daily.dev/posts/announcing-linkerd-2-19-post-quantum-cryptography-5blebeq0f
