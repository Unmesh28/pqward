#!/bin/sh
# Starts the interop peers, runs the ignored interop tests against them, stops the peers.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here"

./gen-certs.sh
# Stop the peers however the script ends, without changing its exit status.
cleanup() {
  (cd "$here" && docker compose down --volumes) >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker compose up -d --build --wait

for port in 9441 9442 9443 9444 9445 9446 9447; do
  tries=0
  until nc -z 127.0.0.1 "$port" 2>/dev/null; do
    tries=$((tries + 1))
    if [ "$tries" -gt 50 ]; then
      echo "peer on port $port did not start" >&2
      docker compose logs >&2
      exit 1
    fi
    sleep 0.2
  done
done

(cd "$here/../.." && cargo test -p qk-scan --test interop -- --ignored)
