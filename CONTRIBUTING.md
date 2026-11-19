# Contributing

Thank you for looking. This is a security tool, so a few rules are stricter than in most projects.

## Before you start

- For a bug or a small fix, open an issue or a pull request directly.
- For a new feature, open an issue first and describe what it is for. Much of this project's value is in what it leaves out.
- For a security problem, do not open an issue. See [SECURITY.md](SECURITY.md).

## What a change must keep true

- **No invented cryptography.** Standard algorithms from maintained libraries only. `cargo deny check` enforces which libraries are allowed.
- **Never claim more than was observed.** A report line is either something the tool saw on a real connection or labelled as inferred. A "YES" needs evidence.
- **No silent downgrade.** If post-quantum protection was asked for and cannot be given, the result is a refusal with a reason.
- **Hostile input is normal.** Anything read from the network, a file or another program is untrusted: no panics, no unbounded reads, no waiting for ever.
- **Plain language.** The reader of every message is not a cryptographer.

## How to work

You need a Rust toolchain (the version is pinned in `rust-toolchain.toml`), a C compiler and CMake.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

All three must pass. `unsafe` is forbidden, and `unwrap` and `expect` are not allowed outside tests.

Write the test first and watch it fail. A fix for a bug comes with the test that reproduces it.

Some checks need Docker and are run separately:

- `tests/interop/run.sh`: real Caddy, nginx, Go, OpenSSL and OpenSSH peers.
- `tests/sdk/run.sh`: the same data through Rust, Node.js, Python and the command line.
- `tests/helm/run.sh` and `tests/helm/cluster.sh`: the Kubernetes chart.

## Licence of contributions

The project is licensed under Apache-2.0. By submitting a contribution you agree that it is licensed under the same terms, as section 5 of the licence says.
