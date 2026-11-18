# QuantumKit

QuantumKit tells you whether your servers are protected against a future quantum computer, in plain language, and what to do about the ones that are not. It checks by making real connections and reporting what was actually negotiated, never what a configuration file claims. It uses only standardized algorithms and maintained cryptographic libraries; it does not invent cryptography.

It has three parts:

- `quantumkit scan` shows whether a server is protected, and what to do if it is not.
- `quantumkit proxy` sits in front of an application that cannot be upgraded and gives its clients post-quantum key exchange.
- `quantumkit doctor` checks a proxy setup and proves, with real connections, that it works.

## Install from source

You need a Rust toolchain, a C compiler and CMake.

```sh
cargo install --locked --path crates/quantumkit
```

## Scan a server

```text
$ quantumkit scan cloudflare.com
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
quantumkit scan shop.example.com api.example.com:8443
quantumkit scan --file hosts.txt          # one target per line, # starts a comment
quantumkit scan --json shop.example.com   # machine-readable report
```

QuantumKit scans only the hosts you name. It does not sweep address ranges.

## The two questions

**Recorded-traffic protection.** Someone can record your encrypted traffic today and decrypt it years from now, once a large quantum computer exists. A server answers YES when a client that offers what current browsers offer gets a post-quantum key exchange. Traffic from such clients is protected from then on. This is the urgent question, and it can be fixed today.

A YES is not a statement about every client. Older clients that cannot do post-quantum key exchange still get the classical one, unless the server refuses them, and the report says which. A server that supports post-quantum key exchange but hands browsers the classical one answers NO.

**Future-impersonation safety.** A quantum computer could also forge a server's certificate. That only matters once such a computer exists, and nothing recorded today is affected. Almost every server answers NOT YET, because public certificate authorities do not issue post-quantum certificates yet. There is nothing to do about it for now. A YES needs the server's key and every signature in the certificate chain it presents to be post-quantum.

Each line says how the fact is known. `observed` means QuantumKit saw it in a connection it made. `inferred` means the server said so about itself, which is a hint and not proof.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Every target is protected against recorded-traffic decryption |
| 1 | At least one target is not protected |
| 2 | No target is unprotected, but at least one could not be assessed |
| 64 | The command line or an input file could not be used |

This makes `quantumkit scan` usable as a check in a build pipeline.

## What a scan makes

For each target QuantumKit looks up the host name once and makes up to three TLS connections to one address, one after another: one offering only post-quantum key exchange, one offering what a current browser offers, and one offering only classical key exchange. On the second it also sends a single `HEAD /` request to read the `Server` header. It sends nothing else and stores nothing.

## Protect an application that cannot be upgraded

Run the proxy in front of it. Clients connect to the proxy; the proxy forwards to your application.

```sh
quantumkit proxy --listen 0.0.0.0:8443 --to http://127.0.0.1:3000 \
    --cert fullchain.pem --key privkey.pem
```

To try it without a certificate, replace `--cert` and `--key` with `--dev-cert`. That makes a self-signed certificate, which clients cannot verify, so it is for local trials only.

Then check the result:

```sh
quantumkit doctor --listen 0.0.0.0:8443 --to http://127.0.0.1:3000 \
    --cert fullchain.pem --key privkey.pem
```

`doctor` takes the same flags as `proxy`. It checks the certificate and its expiry, reaches the application, scans the proxy the way `scan` would, and reports how many clients still connect without post-quantum key exchange.

### Two policies

| Policy | What it does |
|---|---|
| `prefer` (default) | Offers post-quantum key exchange first. Older clients still connect, and each one is logged and counted. |
| `require` | Accepts post-quantum key exchange only, over TLS 1.3 only. Other clients are refused. |

Start with `prefer`. It cannot lock anyone out. `doctor` tells you how many connections were classical; when that number stays at zero, `--policy require` will turn nobody away.

### What the proxy does and does not protect

- It protects the connection between clients and the proxy.
- It sees your traffic in the clear, because it has to forward it. Run it where you would trust a load balancer.
- The connection from the proxy to your application is a separate one. On the same machine (`http://127.0.0.1:...`) nothing leaves the host. To another machine, use an `https://` address; plain `http://` there is unencrypted, and the proxy warns about it.
- An `https://` application is verified like any other TLS server. For a private certificate authority use `--upstream-ca ca.pem`. For a self-signed certificate that will never validate, `doctor` prints an `--upstream-pin` value that trusts exactly that server's key. There is no option to skip verification.
- An application that only speaks TLS 1.1 or older cannot be reached over TLS. Put the proxy on the same machine and forward over plain HTTP.

### Running it

Every flag can also go in a configuration file, passed with `--config`. Flags override the file.

```toml
version = 1
listen = "0.0.0.0:8443"
upstream = "http://127.0.0.1:3000"
policy = "prefer"
cert = "fullchain.pem"
key = "privkey.pem"
```

- Logs are one JSON object per line on standard output. Each connection records the key exchange that was negotiated.
- Health and metrics are served on `127.0.0.1:9090` (`/healthz`, and `/metrics` in Prometheus format). `--admin-listen` moves it; it has no authentication, so keep it off public networks.
- `SIGHUP` reloads the certificate and policy. The new configuration is checked first; if anything is wrong the proxy keeps running with what it had.
- `SIGTERM` stops accepting connections and lets requests in progress finish.
- `quantumkit healthcheck` exits 0 when a running proxy is healthy. The container image uses it as its health check.

In a container:

```sh
docker run -p 8443:8443 -v "$PWD/certs:/certs:ro" quantumkit \
    proxy --to http://app:3000 --cert /certs/fullchain.pem --key /certs/privkey.pem
```

| Command | Exit code |
|---|---|
| `proxy` | 0 after a clean stop, 64 if the configuration cannot be used |
| `doctor` | 0 if no check failed, 1 if one did |
| `healthcheck` | 0 healthy, 1 not |

## What QuantumKit cannot do

- It cannot protect traffic that someone has already recorded.
- It cannot see or change cryptography inside third-party services you use.
- It cannot give you a post-quantum certificate for a public website. That depends on browsers and certificate authorities.
- It cannot fix devices with built-in RSA or elliptic-curve keys.
- `scan` looks at TLS endpoints only. It does not inspect source code, databases, stored files or SSH.
- The proxy forwards HTTP. It does not carry other protocols, and WebSocket upgrades are not passed through yet.
- It assesses the server that answers. If that is a CDN or load balancer, the connection behind it is not seen.
- A host name with several addresses is assessed at one of them. The JSON report names it.
- It offers the post-quantum key exchanges its TLS library supports: X25519MLKEM768, SecP256r1MLKEM768, ML-KEM-768 and ML-KEM-1024. A server that supports only SecP384r1MLKEM1024 is reported as refusing what QuantumKit can offer.

A YES on the first question means the key exchange with that server is protected for current clients. It does not mean the whole system is.

## Licence

Apache-2.0.
