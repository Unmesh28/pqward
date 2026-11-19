# Changelog

Every release so far is a pre-release: the software has not had an independent security review.

## 0.5.0

- `ask`: an optional helper that turns a plain sentence into one of QuantumKit's own commands, using a language model the user installs separately. The model only suggests; every suggestion is checked, shown and confirmed before it runs. Not yet tried with a real model.

## 0.4.0

- `pki init` and `pki issue`: a private certificate authority with post-quantum (ML-DSA-65) certificates.
- Client certificates on both sides of the proxy, so two QuantumKit instances can prove who they are to each other.
- A Helm chart for Kubernetes.
- `cbom merge`: combine the scan's inventory with one made from source code.

## 0.3.0

- Preview: `seal`, `open`, `sign` and `verify` for your own data, from Rust, Node.js, Python and the command line. `seal`/`open` are built on a draft standard and may change format.

## 0.2.0

- Outbound mode: post-quantum connections for calls an application makes to other services.
- WebSocket pass-through.
- SSH server scanning.
- Cryptographic inventory export (CycloneDX 1.6 CBOM).

## 0.1.0

- `scan`: is this server protected against recorded-traffic decryption, and what to do if not.
- `proxy`: post-quantum key exchange in front of an application that cannot be upgraded.
- `doctor`: check a proxy set-up with real connections.
