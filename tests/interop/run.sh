#!/bin/sh
# Starts the interop peers, runs the ignored interop tests against them, drives the
# packaged proxy with OpenSSL and curl, then stops the peers.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here"

./gen-certs.sh

# A private post-quantum authority and certificates, made by QuantumKit itself,
# for the two proxies that prove who they are to each other and for an OpenSSL
# client. Made fresh each run: `pki` never overwrites.
rm -rf certs/pki
pki() {
  (cd "$here/../.." && cargo run -q --locked -p quantumkit -- pki "$@") >/dev/null
}
pki init --dir "$here/certs/pki"
pki issue --dir "$here/certs/pki" --out "$here/certs/pki/server" \
  --name proxy-mtls --name localhost --name 127.0.0.1
pki issue --dir "$here/certs/pki" --out "$here/certs/pki/sidecar" --name interop-sidecar --client
pki issue --dir "$here/certs/pki" --out "$here/certs/pki/openssl" --name openssl-client --client
# The peers run as different users inside their containers. These keys protect nothing.
chmod 644 certs/pki/*.key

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

for port in 9441 9442 9443 9444 9445 9446 9447 9450 9451 9452 9453 9422 9423; do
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

# Certificates on both sides, from `quantumkit pki`. OpenSSL is the independent
# implementation: it must accept the ML-DSA server certificate, and the proxy
# must accept OpenSSL's ML-DSA client certificate and nothing less.
pki_client="--cacert /certs/pki/ca.pem --cert /certs/pki/openssl.pem --key /certs/pki/openssl.key"
check "OpenSSL verifies the proxy's ML-DSA certificate and is served with its own" \
  "curl -s --max-time 10 $pki_client https://proxy-mtls:8443/ | grep -q ok"
check "the handshake was signed with ML-DSA-65 on both sides, over the hybrid key exchange" \
  'out="$(openssl s_client -connect proxy-mtls:8443 -CAfile /certs/pki/ca.pem -cert /certs/pki/openssl.pem -key /certs/pki/openssl.key -verify_return_error </dev/null 2>&1)"
   echo "$out" | grep -q "Verification: OK" \
     && echo "$out" | grep -qi "Peer signature type: mldsa65" \
     && echo "$out" | grep -q "X25519MLKEM768"'
check "a client without a certificate is refused" \
  '! curl -s --max-time 10 --cacert /certs/pki/ca.pem https://proxy-mtls:8443/'
check "a client with a certificate from another authority is refused" \
  '! curl -s --max-time 10 --cacert /certs/pki/ca.pem --cert /certs/cert.pem --key /certs/key.pem https://proxy-mtls:8443/'
check "the proxy counted the clients it turned away for their certificate" \
  'curl -s --max-time 10 http://proxy-mtls:9090/metrics | grep -q "quantumkit_handshake_failures_total{reason=\"client_cert\"}"'

# Two packaged QuantumKit containers: an application reaches the Go peer through
# an outbound proxy and an inbound one, each presenting a certificate to the other.
mtls_app() {
  if docker compose exec -T mtls-app sh -c "$2"; then
    echo "ok: $1"
  else
    echo "FAILED: $1" >&2
    docker compose logs proxy-mtls proxy-mtls-outbound >&2
    exit 1
  fi
}
mtls_app "an application reaches the Go peer through two QuantumKit proxies with certificates on both sides" \
  'curl -s --max-time 10 http://127.0.0.1:8080/ | grep -q ok'
mtls_app "the connection between the two proxies used the hybrid key exchange" \
  'curl -s --max-time 10 http://127.0.0.1:9090/metrics | grep -q "quantumkit_upstream_handshakes_total{group=\"X25519MLKEM768\",tls=\"1.3\",post_quantum=\"true\"}"'
if docker compose logs proxy-mtls | grep '"event":"connection"' | grep -q '"client_cert":"CN=interop-sidecar"'; then
  echo "ok: the inbound proxy logged the outbound one by its certificate"
else
  echo "FAILED: the inbound proxy did not log the outbound one by its certificate" >&2
  docker compose logs proxy-mtls >&2
  exit 1
fi
