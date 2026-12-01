# pqward

**Post-quantum cryptography (PQC) readiness scanner and TLS proxy. See whether your servers are protected against quantum computers, fix the ones that are not, and prove it.**

![A terminal running pqward scan on two websites. cloudflare.com is protected against quantum computers. wikipedia.org is not, and gets a fix.](docs/scan.svg)

A real run on 19 November 2026; results change as sites are updated.

pqward tells you whether your servers are protected against a future quantum computer, in plain language, and what to do about the ones that are not. It checks by making real connections and reporting what was actually negotiated, never what a configuration file claims. It uses only standardized algorithms and maintained cryptographic libraries; it does not invent cryptography.

> **Status: pre-release.** pqward is tested against real servers and independent implementations, but it has not had an independent security review. Do not treat it as production-ready until it has. See [SECURITY.md](SECURITY.md) to report a problem.

It has three parts:

- `pqward scan` shows whether a web or SSH server is protected, and what to do if it is not. It can also write the result as a cryptographic inventory.
- `pqward proxy` sits in front of an application that cannot be upgraded and gives its clients post-quantum key exchange. In outbound mode it does the same for connections the application makes to other services.
- `pqward doctor` checks a proxy setup and proves, with real connections, that it works.

Around those: `pqward pki` makes post-quantum certificates for connections between your own systems, `pqward cbom merge` combines the scan's inventory with one made from your source code, and a Helm chart runs the proxy in Kubernetes.

If you do not know the commands, `pqward ask "is shop.example.com protected?"` can suggest the right one: see [Ask in your own words](#ask-in-your-own-words-optional). That helper is optional and off until you set it up.

It also includes a small library, in preview, for encrypting and signing your own data with post-quantum algorithms: see [Encrypt and sign your own data](#encrypt-and-sign-your-own-data-preview).

## Install

Download a ready-made program from the [releases page](https://github.com/Unmesh28/pqward/releases), or in one line:

```sh
# Linux on x86-64 (for ARM, replace amd64 with arm64)
curl -L https://github.com/Unmesh28/pqward/releases/latest/download/pqward-linux-amd64.tar.gz | tar xz
# macOS on Apple Silicon
curl -L https://github.com/Unmesh28/pqward/releases/latest/download/pqward-macos-arm64.tar.gz | tar xz

./pqward scan example.com
```

Each download comes with a SHA-256 checksum and a Sigstore signature made by the release workflow.

### From source

You need a Rust toolchain, a C compiler and CMake.

```sh
git clone https://github.com/Unmesh28/pqward && cd pqward
cargo install --locked --path crates/pqward
```

## Scan a server

```text
$ pqward scan cloudflare.com
cloudflare.com:443
  Recorded-traffic protection   YES       hybrid key exchange X25519MLKEM768 (observed)
  Older clients                 still get classical key exchange (observed)
  Future-impersonation safety   NOT YET   certificate is ECDSA P-256 (observed)
                                          Nothing to do: public certificate authorities do not issue post-quantum certificates yet.
  Server software               cloudflare (inferred from Server header)

Scanned 1 target: 1 protected, 0 not protected, 0 could not be assessed
```

Give it host names, `host:port`, or pasted `https://` addresses. The port defaults to 443.

```sh
pqward scan shop.example.com api.example.com:8443
pqward scan --file hosts.txt          # one target per line, # starts a comment
pqward scan --json shop.example.com   # machine-readable report
```

pqward scans only the hosts you name. It does not sweep address ranges.

### SSH servers

Write the target as `ssh://host` (port 22 unless you give another):

```text
$ pqward scan ssh://git.example.com
ssh://git.example.com:22
  Recorded-traffic protection   YES       post-quantum key exchange offered: mlkem768x25519-sha256 (observed)
  Chosen by                     the client; OpenSSH 9.9 and later pick this one by default, OpenSSH 9.0 to 9.8 get a classical one
  Older clients                 still get classical key exchange (observed)
  Future-impersonation safety   NOT YET   host keys offered: ssh-ed25519 (observed)
                                          Nothing to do: no post-quantum host key type is standardized yet.
```

An SSH server announces what it offers before any login, so the scan needs no account: it reads the offer and disconnects. In SSH the client decides which key exchange is used, so YES means the server offers a post-quantum one, not that every client will choose it. The "Chosen by" line says which OpenSSH versions do, for the particular key exchanges this server offers.

### A cryptographic inventory

`--cbom` prints what the scan observed as a CycloneDX 1.6 cryptographic bill of materials, a format other inventory and compliance tools read:

```sh
pqward scan --cbom --file hosts.txt > inventory.cdx.json
```

It lists each endpoint, the key exchanges, cipher and certificate algorithms seen there, and the post-quantum security category of each algorithm. The exit code is the same as without `--cbom`.

A scan sees what your servers negotiate. It does not see what your code calls. A source-code scanner such as [CBOMkit](https://github.com/cbomkit/cbomkit) does, and writes the same format, so the two can be put in one file:

```sh
pqward cbom merge inventory.cdx.json source-code.cdx.json --out everything.cdx.json
```

See [docs/combining-inventories.md](docs/combining-inventories.md) for what the merge does and does not do.

## The two questions

**Recorded-traffic protection.** Someone can record your encrypted traffic today and decrypt it years from now, once a large quantum computer exists. A server answers YES when a client that offers what current browsers offer gets a post-quantum key exchange. Traffic from such clients is protected from then on. This is the urgent question, and it can be fixed today.

A YES is not a statement about every client. Older clients that cannot do post-quantum key exchange still get the classical one, unless the server refuses them, and the report says which. A server that supports post-quantum key exchange but hands browsers the classical one answers NO.

**Future-impersonation safety.** A quantum computer could also forge a server's certificate. That only matters once such a computer exists, and nothing recorded today is affected. Almost every server answers NOT YET, because public certificate authorities do not issue post-quantum certificates yet. There is nothing to do about it for now. A YES needs the server's key and every signature in the certificate chain it presents to be post-quantum.

Each line says how the fact is known. `observed` means pqward saw it in a connection it made. `inferred` means the server said so about itself, which is a hint and not proof.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Every target is protected against recorded-traffic decryption |
| 1 | At least one target is not protected |
| 2 | No target is unprotected, but at least one could not be assessed |
| 64 | The command line or an input file could not be used |

This makes `pqward scan` usable as a check in a build pipeline.

## What a scan makes

For an SSH target pqward makes one connection, sends its own identification line, reads the server's offer and disconnects.

For each TLS target pqward looks up the host name once and makes up to three TLS connections to one address, one after another: one offering only post-quantum key exchange, one offering what a current browser offers, and one offering only classical key exchange. On the second it also sends a single `HEAD /` request to read the `Server` header. It sends nothing else and stores nothing.

## Protect an application that cannot be upgraded

Run the proxy in front of it. Clients connect to the proxy; the proxy forwards to your application.

```sh
pqward proxy --listen 0.0.0.0:8443 --to http://127.0.0.1:3000 \
    --cert fullchain.pem --key privkey.pem
```

To try it without a certificate, replace `--cert` and `--key` with `--dev-cert`. That makes a self-signed certificate, which clients cannot verify, so it is for local trials only.

Then check the result:

```sh
pqward doctor --listen 0.0.0.0:8443 --to http://127.0.0.1:3000 \
    --cert fullchain.pem --key privkey.pem
```

`doctor` takes the same flags as `proxy`. It checks the certificate and its expiry, reaches the application, scans the proxy the way `scan` would, and reports how many clients still connect without post-quantum key exchange.

### Protect connections your application makes

Outbound mode is for the other direction: your application calls a service elsewhere, and cannot make a post-quantum connection itself. Run pqward beside it and point the application at the local port:

```sh
pqward proxy --outbound --listen 127.0.0.1:8080 --to https://api.partner.example
```

The application sends plain HTTP to `http://127.0.0.1:8080`; pqward makes the TLS connection to the remote service, offering post-quantum key exchange first, and verifies the service's certificate. Because the local side is unencrypted, outbound mode only listens on this machine. In Kubernetes or Docker, run it in the same pod or network namespace as the application, as a sidecar.

In this mode the policy is about the connection out. `prefer` uses post-quantum key exchange when the remote service offers it and logs and counts when it does not. `require` refuses to connect to a service that does not offer it, and your application gets a 502 that says why. The proxy sends the remote service its own host name and adds nothing about your application.

Outbound mode forwards to that one service and nothing else. It is not a general HTTP proxy: do not set it as `HTTP_PROXY`. A request that names another host is refused with status 421, so that an application's credentials are never delivered to the wrong service by mistake.

When it starts, the proxy makes one connection to the remote service to check it, and logs and counts it like any other. After that it connects only when your application sends a request.

`doctor --outbound ...` checks the remote service and tells you which key exchange it negotiates.

### Two policies

| Policy | What it does |
|---|---|
| `prefer` (default) | Offers post-quantum key exchange first. Older clients still connect, and each one is logged and counted. |
| `require` | Accepts post-quantum key exchange only, over TLS 1.3 only. Other clients are refused. |

Start with `prefer`. It keeps serving every client that speaks TLS 1.2 or newer, whether or not it can do post-quantum key exchange. `doctor` tells you how many connections were classical; when that number stays at zero, `--policy require` will turn nobody away.

Under `prefer`, a client that offers a post-quantum key exchange always gets one, even if it lists a classical one first.

A `pqward scan` of your proxy counts as one classical connection, because it tests whether classical clients are still accepted. `doctor` does not make that connection, so it never adds to the classical count it reports. When the listener asks for client certificates, each `doctor` run adds two refused handshakes to the failure count: its own, made to confirm that a client without a certificate is turned away.

### Certificates on both sides

Key exchange protects what is said. A certificate proves who is speaking, and today's certificates use signatures a quantum computer could forge. Public websites cannot change that yet, because browsers do not accept post-quantum certificates. Connections between your own systems can: you decide what they trust.

`pqward pki` makes a small private certificate authority whose certificates use ML-DSA-65, a final post-quantum signature standard:

```sh
pqward pki init  --dir pki
pqward pki issue --dir pki --name orders.internal --out orders          # for a server
pqward pki issue --dir pki --name billing --client --out billing        # for a client
```

`pki/ca.pem` is what everything that should trust these certificates needs. `pki/ca.key` must stay secret: whoever has it can issue certificates your systems will trust. Certificates last 90 days unless `--days` says otherwise.

An inbound proxy given `--client-ca` serves only clients that present a certificate from that authority. An outbound proxy presents one with `--upstream-client-cert`. Together, an application reaches another through two pqward instances that each prove who they are, over post-quantum key exchange:

```sh
# next to the orders service
pqward proxy --policy require --to http://127.0.0.1:3000 \
    --cert orders.pem --key orders.key --client-ca pki/ca.pem

# next to the billing application, which now calls http://127.0.0.1:8080
pqward proxy --outbound --policy require --to https://orders.internal:8443 \
    --upstream-ca pki/ca.pem --upstream-client-cert billing.pem --upstream-client-key billing.key
```

The inbound proxy logs each client's certificate subject (`"client_cert":"CN=billing"`) and counts the ones it turns away (`pqward_handshake_failures_total{reason="client_cert"}`). `doctor` confirms the rule by observation: its own connection, which has no certificate, must be refused. A scan of such a listener answers YES to both questions.

What is not there:

- No revocation. A certificate works until it expires, and not after: the proxy does not resume earlier sessions for these clients, and it closes a connection when the certificate that opened it expires. Issue short-lived ones. If the authority's key is exposed, make a new authority, give the proxies its `ca.pem`, and reload them: connections that were open are closed at the reload.
- No automatic renewal. Before a certificate expires, issue a new one into the same files and reload the proxy (`SIGHUP`). That applies to the listener's certificate and to the one the proxy presents to its upstream. `doctor` says how many days the latter has left, and warns in the last 14.
- When client certificates are in use, a reload closes the connections that were open, once the requests on them have finished. Clients reconnect.
- An outbound proxy presents its certificate for whatever is sent to its local port. Any program that can reach that port on the machine, or in the pod, speaks with that certificate's name.
- No optional mode. With `--client-ca`, a client without a certificate completes no request.
- The proxy checks that a client has a certificate from the authority. It does not pass the client's name on to your application, and it does not decide which clients may call which paths.
- Only TLS 1.3 clients that know ML-DSA can connect to a listener with one of these certificates: pqward, OpenSSL 3.5 or later, and other current libraries. Browsers cannot. A client that speaks TLS 1.3 but does not know ML-DSA is counted as `reason="no_shared_signature"`; one that only speaks TLS 1.2 is counted under `other`. This is for your own systems, not for a public website.

### What the proxy does and does not protect

- It protects the connection between clients and the proxy.
- It sees your traffic in the clear, because it has to forward it. Run it where you would trust a load balancer.
- The connection from the proxy to your application is a separate one. On the same machine (`http://127.0.0.1:...`) nothing leaves the host. To another machine, use an `https://` address; plain `http://` there is unencrypted, and the proxy warns about it.
- An `https://` application is verified like any other TLS server. For a private certificate authority use `--upstream-ca ca.pem`. For a self-signed certificate that will never validate, `doctor` prints an `--upstream-pin` value that trusts exactly that server's key. A pin trusts the key and nothing else: the name and expiry date in the certificate are no longer checked, and the pin must be updated if the application gets a new key. There is no option to skip verification.
- An application that only speaks TLS 1.1 or older cannot be reached over TLS. Put the proxy on the same machine and forward over plain HTTP.

### What your application sees

The proxy forwards each request as HTTP/1.1 with the path, method, body and `Host` header unchanged. It also:

- sets `X-Forwarded-For` and `X-Real-IP` to the address of the client that connected to the proxy, `X-Forwarded-Proto` to `https`, `X-Forwarded-Host` to the original host, and a matching `Forwarded` header;
- removes any of those headers that the client sent itself, so a client cannot claim to be someone else. If another proxy sits in front of this one, your application will see that proxy's address;
- removes headers that belong to the client's connection (`Connection`, `Keep-Alive`, `Upgrade`, `Proxy-Authorization` and the like);
- joins cookies that HTTP/2 clients split into one `Cookie` header;
- passes WebSocket connections through: after the upgrade it carries the bytes unchanged in both directions. An open WebSocket keeps its connection slot, and is closed when the proxy stops;
- refuses requests it cannot forward safely, with status 400: a target that is not a path (such as `*`), more than one `Host` header, or a `Host` that is not plain text.

When something goes wrong the client gets a short plain-text answer from the proxy:

| Status | Meaning |
|---|---|
| 400 | The request could not be forwarded as written |
| 421 | Outbound mode only: the request named a host other than the configured service |
| 413 | The request body is larger than the limit |
| 502 | Your application did not answer, or its certificate was not trusted |
| 503 | The proxy is already forwarding as many requests as it is set to allow |
| 504 | Your application did not answer in time |

### Limits

Each has a default and can be changed in the `[limits]` section of the configuration file.

| Key | Default | What it bounds |
|---|---|---|
| `max_connections` | 1024 | Client connections open at once. More are refused immediately. |
| `max_in_flight_requests` | 2048 | Requests being forwarded at once, across all connections. More get 503. |
| `handshake_timeout_secs` | 10 | Time to finish the TLS handshake. |
| `header_timeout_secs` | 10 | Time to send a request's headers. |
| `upstream_timeout_secs` | 30 | Time your application has to start answering, counted from when the request has been sent to it in full. |
| `idle_timeout_secs` | 60 | Time a connection may sit with no request in progress, and time a request in progress may go without any data moving. |
| `tunnel_idle_timeout_secs` | 300 | Time a WebSocket may carry no data in either direction. |
| `max_header_bytes` | 65536 | Size of a request's headers. |
| `max_body_bytes` | 104857600 | Size of a request body. |
| `shutdown_grace_secs` | 30 | Time requests in progress get to finish when the proxy stops. |

### Running it

Every flag can also go in a configuration file, passed with `--config`. Flags override the file.

```toml
version = 1
listen = "0.0.0.0:8443"
upstream = "http://127.0.0.1:3000"
policy = "prefer"
cert = "fullchain.pem"
key = "privkey.pem"

# Serve only clients with a certificate from this authority.
# client_ca = "pki/ca.pem"

# Only for an https:// upstream. Give `ca` or `pin`, not both.
# [upstream_tls]
# ca = "private-ca.pem"
# pin = "sha256:..."        # `pqward doctor` prints the value
# client_cert = "me.pem"    # presented to an upstream that asks for one
# client_key = "me.key"

# [limits]
# idle_timeout_secs = 60
```

- Logs are one JSON object per line on standard output. Each connection records the key exchange that was negotiated.
- Health and metrics are served on `127.0.0.1:9090` (`/healthz`, and `/metrics` in Prometheus format). `--admin-listen` moves it; it has no authentication, so keep it off public networks.
- `SIGHUP` re-reads the files: the certificate, the policy, the client authority, and the trust and client certificate used towards the upstream. Everything is checked first; if anything is wrong the proxy keeps running with what it had. In outbound mode the policy cannot change without a restart.
- `SIGTERM` stops accepting connections and lets requests in progress finish.
- `pqward healthcheck` exits 0 when a running proxy is healthy, meaning it is accepting client connections. The container image uses it as its health check.

In a container the proxy runs as user 65532, so the certificate and key files must be readable by that user. The built-in health check asks `127.0.0.1:9090` inside the container; it only works with the default admin address or `--admin-listen 0.0.0.0:9090`.

```sh
docker run -p 8443:8443 -v "$PWD/certs:/certs:ro" pqward \
    proxy --to http://app:3000 --cert /certs/fullchain.pem --key /certs/privkey.pem
```

| Command | Exit code |
|---|---|
| `proxy` | 0 after a clean stop, 64 if the configuration cannot be used |
| `doctor` | 0 if no check failed, 1 if one did |
| `healthcheck` | 0 healthy, 1 not |
| `pki init`, `pki issue`, `cbom merge` | 0 done, 64 if the command or a file cannot be used; nothing is written in that case |
| `ask` | the suggested command's own code if it ran, 0 if you declined, 64 if there was no usable suggestion |

### Kubernetes

The chart in [deploy/helm/pqward](deploy/helm/pqward) runs the proxy in front of a Service. pqward does not publish a container image, so build `deploy/docker/Dockerfile` and push it to your own registry first.

```sh
kubectl create secret tls app-tls --cert fullchain.pem --key privkey.pem
helm install pqward deploy/helm/pqward \
    --set image.repository=registry.example/pqward \
    --set upstream=http://my-app.default.svc.cluster.local:8080 \
    --set tls.secretName=app-tls
```

It runs two replicas as a non-root user with a read-only file system, uses `pqward healthcheck` for its probes, and keeps health and metrics on loopback unless `metrics.expose` is set. `clientCa.secretName` turns on client certificates. `values.yaml` describes every setting.

In outbound mode (`--set mode=outbound`) the proxy has to run in the same pod as the application that uses it, which a chart cannot arrange for someone else's workload. The chart then installs only the configuration and prints the container to add to your pod.

`kubectl create secret tls` prints "failed to parse private key" for an ML-DSA key from `pqward pki`. It creates the Secret all the same, and the proxy reads it.

Changing a Secret does not restart the pods, and the proxy reads its certificates when it starts. After renewing a certificate or replacing the client authority, run `kubectl rollout restart deployment/<release>-pqward`. With 90-day certificates, put that in the same step as the renewal.

## Ask in your own words (optional)

`ask` hands your sentence to a small language model that you install yourself, shows you the pqward command it suggests, and runs it only after you say yes:

```
$ pqward ask "is shop.example.com protected against quantum computers?"
Suggested command:

    pqward scan shop.example.com

What it does: Makes a few test connections to that server and reports whether it is protected. Changes nothing.
The suggestion came from the assistant program you chose. The result comes from the command.
Run it? [y/N]
```

The model only chooses which command you mean. It never decides whether anything is protected: that comes from the command, which behaves exactly as if you had typed it. pqward checks every suggestion before showing it. It must be one of five actions (`scan`, `proxy`, `doctor`, `pki init`, `pki issue`), and every server, port and file in it must be a word you typed, used in your spelling, so a model cannot point a command at anything that is not in your sentence. It can still pick the wrong one of your words, which is why you are shown the command and a plain description of it first.

pqward contains no model, and nothing else in it uses one. `ask` is also the only command that starts another program: the one you name, directly, never through a shell. [docs/assistant.md](docs/assistant.md) has the rules in full and how to point it at a model such as Needle. The helper's checks are tested with stand-in programs; it has not been tried with a real model yet.

## Encrypt and sign your own data (preview)

The scanner and proxy protect connections. For data you store or pass around yourself, such as files, backups or messages, pqward has four operations:

| Operation | What it does |
|---|---|
| `seal` | Encrypts data so that only the holder of a private key can read it |
| `open` | Decrypts it |
| `sign` | Signs data so that others can check it came from you and was not changed |
| `verify` | Checks a signature |

From the command line:

```sh
pqward keygen seal --public backup.pub --private backup.key
pqward seal --to backup.pub --in records.db --out records.db.sealed
pqward open --key backup.key --in records.db.sealed --out records.db

pqward keygen sign --public release.pub --private release.key
pqward sign --key release.key --in app.tar.gz --out app.tar.gz.sig
pqward verify --key release.pub --in app.tar.gz --signature app.tar.gz.sig
```

`keygen` never overwrites a file and makes the private key readable by you only. `open` and `verify` exit 1 when the answer is no. `--context` on `seal` ties the result to a purpose, such as a file name; `open` then needs the same text.

`seal` keeps data secret and detects any change to it. It does not show who sealed it: anyone with your public key can seal to you. When it matters where data came from, `sign` it too.

The same operations are available as packages for Node.js (`bindings/node`) and Python (`bindings/python`), built from the same code, so data sealed by one opens in the others.

These packages are not published to npm or PyPI. Do not install a package called `pqward` from either: it would not be this one. Build them from this repository with `bindings/node/build.sh` and `bindings/python/build.sh`, then load them from those directories:

```js
const pqward = require('./bindings/node');
const { publicKey, privateKey } = pqward.generateSealKey();
const sealed = pqward.seal(publicKey, Buffer.from('hello'));
pqward.open(privateKey, sealed); // <Buffer 68 65 6c 6c 6f>
```

```python
import sys; sys.path.insert(0, "bindings/python")
import pqward
public_key, private_key = pqward.generate_seal_key()
sealed = pqward.seal(public_key, b"hello")
pqward.open(private_key, sealed)  # b"hello"
```

### What "preview" means here

- **Signing is final.** `sign` and `verify` use ML-DSA-65, a published standard (FIPS 204). The signatures are plain ML-DSA-65 behind a short header, and OpenSSL verifies them.
- **Sealing follows a draft.** `seal` and `open` use HPKE (RFC 9180) with the hybrid post-quantum key encapsulation from draft-ietf-hpke-pq, which is not yet a final standard. Sealed data carries a format version; later releases will keep reading this version, but may write a newer one.
- **The library under it is young.** Sealing is built on `hpke-rs` and libcrux, both before version 1.0. Parts of libcrux are formally verified (ML-KEM-768, X25519, HKDF); its AES-GCM, SHA-3, the code that combines the two key exchanges, and its random number generator are not yet. pqward's tests check the key encapsulation against the test vector published in the draft.
- Until the standard is final and this code has had an independent security review, do not make a sealed file your only copy of anything, and keep private keys the way you would keep any secret: this release has no key rotation, hardware-backed storage or recovery.
- `seal`, `sign` and `verify` each handle one piece of data up to 1 GiB, held in memory. Anything larger is refused, never cut short.

The byte formats are documented in [docs/sdk-format.md](docs/sdk-format.md).

## What pqward cannot do

- It cannot protect traffic that someone has already recorded.
- It cannot see or change cryptography inside third-party services you use.
- It cannot give you a post-quantum certificate for a public website. That depends on browsers and certificate authorities. `pqward pki` makes them for connections between your own systems only.
- It cannot fix devices with built-in RSA or elliptic-curve keys.
- `scan` looks at TLS and SSH endpoints. It does not inspect source code, databases or stored files. `cbom merge` can combine its inventory with one from a tool that reads source code; it does not make that inventory itself.
- The proxy forwards HTTP and WebSockets. It does not carry other protocols; a request to switch to anything else is forwarded as an ordinary request.
- It assesses the server that answers. If that is a CDN or load balancer, the connection behind it is not seen.
- A host name with several addresses is assessed at one of them. The JSON report names it.
- It offers the post-quantum key exchanges its TLS library supports: X25519MLKEM768, SecP256r1MLKEM768, ML-KEM-768 and ML-KEM-1024. A server that supports only SecP384r1MLKEM1024 is reported as refusing what pqward can offer.

A YES on the first question means the key exchange with that server is protected for current clients. It does not mean the whole system is.

## Privacy

pqward collects nothing. It has no telemetry, no account, no update check and no server of its own. It connects only to the servers you name, and to its own health port on your machine. Reports and logs are written where you tell it to write them and go nowhere else. The optional `ask` helper hands your sentence to a program you chose and installed; pqward itself sends it nowhere.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md). Why the tool is built the way it is, and what it deliberately leaves out, is in the [design document](docs/design.md).

## Built on

pqward does not implement cryptography. It puts existing, maintained open-source work together, chiefly [rustls](https://github.com/rustls/rustls) and [AWS-LC](https://github.com/aws/aws-lc) through [aws-lc-rs](https://github.com/aws/aws-lc-rs) for TLS and the post-quantum algorithms, [Tokio](https://tokio.rs) and [hyper](https://hyper.rs) for networking, [rcgen](https://github.com/rustls/rcgen) for certificates, and [hpke-rs](https://github.com/cryspen/hpke-rs) with [libcrux](https://github.com/cryspen/libcrux) for the sealing preview. The Rust components and their licences are listed in [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md). The original notices for AWS-LC, the Rust standard library and musl are in [licenses](licenses).

## Licence

Apache-2.0. There is no warranty: see sections 7 and 8 of the [licence](LICENSE). The licences of the components it is built from are in [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md), with notes on particular ones in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
