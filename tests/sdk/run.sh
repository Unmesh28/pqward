#!/bin/sh
# Builds the Node and Python packages and checks that Rust, Node, Python and the
# command line all agree: each opens and verifies the shared vectors, and what
# any one of them seals or signs, every other one opens or verifies.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
cd "$root"

cargo build --locked -p quantumkit
"$root/bindings/node/build.sh"
"$root/bindings/python/build.sh"
cli="$root/target/debug/quantumkit"

echo "== each language's own tests, including the shared vectors"
cargo test --locked -p qk-seal
(cd bindings/node && node --test test/sdk.test.js)
(cd bindings/python && python3 -m unittest discover -s tests)

echo "== an independent implementation checks the signature format"
if openssl list -signature-algorithms 2>/dev/null | grep -qi 'ml-dsa-65'; then
  cargo test --locked -p qk-seal --test vectors -- --ignored openssl_verifies
  cargo test --locked -p quantumkit --test pki_cli -- --ignored openssl_verifies
else
  echo "skipped: this OpenSSL has no ML-DSA (needs 3.5 or later)"
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
printf 'cross-language message \000\377 with binary\n' > "$work/message"
context="cross test"

"$cli" keygen seal --public "$work/seal.pub" --private "$work/seal.key"
"$cli" keygen sign --public "$work/sign.pub" --private "$work/sign.key"

# The three front ends, with one calling convention.
run() {
  tool="$1"; shift
  case "$tool" in
    cli)
      command="$1"; key="$2"; shift 2
      case "$command" in
        seal) "$cli" seal --to "$key" --in "$1" --out "$2" --context "$3" ;;
        open) "$cli" open --key "$key" --in "$1" --out "$2" --context "$3" ;;
        sign) "$cli" sign --key "$key" --in "$1" --out "$2" ;;
        verify) "$cli" verify --key "$key" --in "$1" --signature "$2" >/dev/null ;;
      esac ;;
    node) node "$here/tool.js" "$@" ;;
    python) python3 "$here/tool.py" "$@" ;;
  esac
}

echo "== what one seals or signs, every one opens or verifies"
for producer in cli node python; do
  run "$producer" seal "$work/seal.pub" "$work/message" "$work/sealed.$producer" "$context"
  run "$producer" sign "$work/sign.key" "$work/message" "$work/signature.$producer"
done
for producer in cli node python; do
  for consumer in cli node python; do
    run "$consumer" open "$work/seal.key" "$work/sealed.$producer" "$work/opened" "$context"
    cmp -s "$work/message" "$work/opened" || { echo "FAILED: $consumer could not open what $producer sealed" >&2; exit 1; }
    run "$consumer" verify "$work/sign.pub" "$work/message" "$work/signature.$producer" \
      || { echo "FAILED: $consumer rejected a signature made by $producer" >&2; exit 1; }
    echo "ok: $producer -> $consumer"
  done
done

echo "== a wrong context and a changed message are refused by every one"
printf 'a different message\n' > "$work/other"
for consumer in cli node python; do
  if run "$consumer" open "$work/seal.key" "$work/sealed.cli" "$work/opened" "wrong context" 2>/dev/null; then
    echo "FAILED: $consumer opened with the wrong context" >&2; exit 1
  fi
  if run "$consumer" verify "$work/sign.pub" "$work/other" "$work/signature.cli" 2>/dev/null; then
    echo "FAILED: $consumer accepted a signature for another message" >&2; exit 1
  fi
  echo "ok: $consumer refuses"
done

echo "== the command line opens and verifies the shared vectors"
python3 - "$here/vectors.json" "$work" <<'PY'
import json, sys
vectors = json.load(open(sys.argv[1]))
for section, names in (("seal", ("private_key", "envelope", "plaintext")), ("sign", ("public_key", "message", "signature"))):
    for name in names:
        open(f"{sys.argv[2]}/v.{section}.{name}", "wb").write(bytes.fromhex(vectors[section][name]))
open(f"{sys.argv[2]}/v.context", "wb").write(bytes.fromhex(vectors["seal"]["context"]))
PY
"$cli" open --key "$work/v.seal.private_key" --in "$work/v.seal.envelope" --out "$work/v.opened" \
  --context "$(cat "$work/v.context")"
cmp -s "$work/v.opened" "$work/v.seal.plaintext" || { echo "FAILED: vector did not open" >&2; exit 1; }
"$cli" verify --key "$work/v.sign.public_key" --in "$work/v.sign.message" --signature "$work/v.sign.signature" >/dev/null
echo "ok: vectors"
echo "all SDK checks passed"
