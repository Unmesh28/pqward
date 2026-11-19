#!/bin/sh
# Builds the extension module and places it where `import pqward` finds it.
# For a wheel to publish, use maturin with pyproject.toml instead.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
(cd "$root" && cargo build --release --locked -p pqward-python)
for built in "$root/target/release/libpqward.dylib" "$root/target/release/libpqward.so"; do
  if [ -f "$built" ]; then
    cp "$built" "$here/pqward.abi3.so"
    exit 0
  fi
done
echo "the extension module was not built" >&2
exit 1
