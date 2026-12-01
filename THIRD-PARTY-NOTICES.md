# Third-party notices

pqward is licensed under Apache-2.0. It is built from open-source components under their own licences. [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md) lists the Rust components with their licence texts. That file is generated, and for some components it holds a standard text without the copyright line. The original files listed below complete it. Both are shipped with every release; `cargo deny check licenses` enforces which licences are allowed. One of those licences asks that you be told where to find the source, which this file does.

## Components under the Mozilla Public License 2.0

The `seal` and `open` operations use these crates, unmodified, as published on crates.io:

| Crate | Source |
|---|---|
| `hpke-rs` | https://crates.io/crates/hpke-rs |
| `hpke-rs-crypto` | https://crates.io/crates/hpke-rs-crypto |
| `hpke-rs-libcrux` | https://crates.io/crates/hpke-rs-libcrux |

Their source code is available at those addresses under the terms of the Mozilla Public License, version 2.0 (https://www.mozilla.org/MPL/2.0/). The exact versions used in a given pqward release are recorded in that release's `Cargo.lock`.

The MPL applies to those crates' own files. It does not change the licence of pqward's code.

## Original licence files

These are copied unchanged into [licenses](licenses):

| File | Covers | From |
|---|---|---|
| `aws-lc-sys-LICENSE.txt`, `aws-lc-LICENSE.txt` | AWS-LC, the C cryptography library, and its Rust bindings | the `aws-lc-sys` 0.47.0 package |
| `aws-lc-rs-LICENSE.txt` | aws-lc-rs | the `aws-lc-rs` 1.19.0 package |
| `rust-standard-library-COPYRIGHT.html` | the Rust standard library and what it includes | the Rust 1.100.0 toolchain |
| `musl-COPYRIGHT.txt` | musl, the C library inside the Linux programs | https://musl.libc.org (version 1.2.5) |

When one of these versions changes, its file has to be replaced by hand.

## Files used only by tests

These are copied unchanged into the repository and are not part of any pqward binary or package:

| File | From | Licence |
|---|---|---|
| `crates/pqward/tests/fixtures/cyclonedx/bom-1.6.schema.json` | https://github.com/CycloneDX/specification | Apache-2.0 |
| `crates/pqward/tests/fixtures/cbomkit/kafka-cbom.json` | https://github.com/cbomkit/cbomkit | Apache-2.0 |
