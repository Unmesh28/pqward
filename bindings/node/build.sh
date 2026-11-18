#!/bin/sh
# Builds the native module and places it where index.js loads it.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
(cd "$root" && cargo build --release --locked -p quantumkit-node)
for built in "$root/target/release/libquantumkit_node.dylib" "$root/target/release/libquantumkit_node.so"; do
  if [ -f "$built" ]; then
    cp "$built" "$here/quantumkit.node"
    exit 0
  fi
done
echo "the native module was not built" >&2
exit 1
