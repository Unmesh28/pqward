# QuantumKit

QuantumKit tells you whether your servers are protected against a future quantum computer, in plain language, and what to do about the ones that are not. It checks by making real connections and reporting what was actually negotiated, never what a configuration file claims. It uses only standardized algorithms and maintained cryptographic libraries; it does not invent cryptography.

This release contains one command, `quantumkit scan`. A reverse proxy for systems that cannot be upgraded, and a `doctor` command, are planned next.

## Install from source

You need a Rust toolchain, a C compiler and CMake.

```sh
cargo install --path crates/quantumkit
```

## Scan a server

```text
$ quantumkit scan cloudflare.com
cloudflare.com:443
  Recorded-traffic protection   YES       hybrid key exchange X25519MLKEM768 (observed)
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

**Recorded-traffic protection.** Someone can record your encrypted traffic today and decrypt it years from now, once a large quantum computer exists. A server answers YES when it negotiates a post-quantum key exchange, which closes that door for traffic from now on. This is the urgent one, and it can be fixed today.

**Future-impersonation safety.** A quantum computer could also forge a server's certificate. That only matters once such a computer exists, and nothing recorded today is affected. Almost every server answers NOT YET, because public certificate authorities do not issue post-quantum certificates yet. There is nothing to do about it for now.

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

For each target QuantumKit makes up to three TLS connections, one after another: one offering only post-quantum key exchange, one offering what a current browser offers, and one offering only classical key exchange. On the second it also sends a single `HEAD /` request to read the `Server` header. It sends nothing else and stores nothing.

## What QuantumKit cannot do

- It cannot protect traffic that someone has already recorded.
- It cannot see or change cryptography inside third-party services you use.
- It cannot give you a post-quantum certificate for a public website. That depends on browsers and certificate authorities.
- It cannot fix devices with built-in RSA or elliptic-curve keys.
- It looks at TLS endpoints only. It does not inspect source code, databases, stored files or SSH.

A YES on the first question means the key exchange is protected. It does not mean the whole system is.

## Licence

Apache-2.0.
