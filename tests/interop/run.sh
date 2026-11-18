#!/bin/sh
# Starts the interop peers, runs the ignored interop tests against them, drives the
# packaged proxy with OpenSSL and curl, then stops the peers.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here"

./gen-certs.sh

# The Go peer's public-key pin, computed by OpenSSL rather than by QuantumKit, so
# the proxy's pinning is checked against an independent implementation.
UPSTREAM_PIN="sha256:$(openssl x509 -in certs/cert.pem -pubkey -noout \
  | openssl pkey -pubin -outform DER \
  | openssl dgst -sha256 -r | cut -d' ' -f1)"
export UPSTREAM_PIN

# Stop the peers however the script ends, without changing its exit status.
cleanup() {
  (cd "$here" && docker compose down --volumes) >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker compose up -d --build --wait

for port in 9441 9442 9443 9444 9445 9446 9447 9450 9451 9452 9422 9423; do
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

# Independent clients, run inside the compose network from the OpenSSL image.
client() {
  docker compose run --rm --no-deps -T --entrypoint sh openssl -c "$1"
}
check() {
  if client "$2"; then
    echo "ok: $1"
  else
    echo "FAILED: $1" >&2
    exit 1
  fi
}
check "OpenSSL negotiates the hybrid with the proxy" \
  'openssl s_client -connect proxy:8443 -groups X25519MLKEM768 </dev/null 2>&1 | grep -q X25519MLKEM768'
check "an OpenSSL client that lists classical first still gets the hybrid" \
  'openssl s_client -connect proxy:8443 -groups X25519:X25519MLKEM768 </dev/null 2>&1 | grep -q X25519MLKEM768'
check "a TLS 1.2 client is served under prefer" \
  'curl -sk --max-time 10 --tls-max 1.2 https://proxy:8443/ | grep -q ok'
check "a TLS 1.2 client is refused under require" \
  '! curl -sk --max-time 10 --tls-max 1.2 https://proxy-require:8443/'
check "a classical-only client is refused under require" \
  '! curl -sk --max-time 10 --curves X25519 https://proxy-require:8443/'
check "a current client is served under require" \
  'curl -sk --max-time 10 https://proxy-require:8443/ | grep -q ok'
check "the admin port reports the hybrid handshakes" \
  'curl -s --max-time 10 http://proxy:9090/metrics | grep -q "group=\"X25519MLKEM768\""'

# Outbound mode as a sidecar: an application container that shares the proxy's
# network namespace talks plain HTTP to loopback; the proxy reaches Caddy over TLS.
app() {
  docker compose exec -T sidecar-app sh -c "$1"
}
check_app() {
  if app "$2"; then
    echo "ok: $1"
  else
    echo "FAILED: $1" >&2
    docker compose logs proxy-outbound caddy >&2
    exit 1
  fi
}
check_app "an application reaches Caddy through the outbound proxy" \
  'test "$(curl -s -o /dev/null -w "%{http_code}" --max-time 10 http://127.0.0.1:8080/)" = 200'
check_app "the outbound connection used the hybrid key exchange" \
  'curl -s --max-time 10 http://127.0.0.1:9090/metrics | grep -q "quantumkit_upstream_handshakes_total{group=\"X25519MLKEM768\",tls=\"1.3\",post_quantum=\"true\"}"'
