#!/usr/bin/env bash
# Checks the Helm chart without a cluster: it lints, renders in each supported
# shape, and the configuration it renders is one `pqward` accepts.
#
# Needs: helm, and a built `pqward` (cargo build -p pqward).
set -euo pipefail
cd "$(dirname "$0")/../.."

chart=deploy/helm/pqward
pqward="${PQWARD:-target/debug/pqward}"
[ -x "$pqward" ] || { echo "build pqward first: cargo build -p pqward" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# The proxy.toml inside a rendered ConfigMap.
config_of() {
  awk '/^  proxy\.toml: \|/ {inside=1; next}
       inside && /^    / {print substr($0, 5); next}
       inside && /^$/ {print ""; next}
       inside {exit}' "$1"
}

# render NAME [helm --set arguments...]: renders into $work/NAME.yaml and checks
# that pqward accepts the configuration, in the mode given by $mode.
render() {
  local name="$1"; shift
  helm template demo "$chart" "$@" > "$work/$name.yaml"
  config_of "$work/$name.yaml" > "$work/$name.toml"
  [ -s "$work/$name.toml" ] || fail "$name: no proxy.toml was rendered"
  local out
  out="$("$pqward" doctor --config "$work/$name.toml" || true)"
  echo "$out" | grep -q "OK    configuration is valid: mode \`$mode\`" \
    || fail "$name: pqward does not accept the rendered configuration:
$(cat "$work/$name.toml")
$out"
  echo "ok: $name renders a configuration pqward accepts"
}

has() { grep -q -- "$2" "$work/$1.yaml" || fail "$1: expected to find: $2"; }
has_not() { ! grep -q -- "$2" "$work/$1.yaml" || fail "$1: did not expect: $2"; }

base=(--set image.repository=registry.example/pqward --set upstream=http://app.default.svc:8080)

echo "== lint"
helm lint "$chart" "${base[@]}" --set tls.secretName=pqward-tls >/dev/null
echo "ok: helm lint"

echo "== inbound, defaults"
mode=inbound
render default "${base[@]}" --set tls.secretName=pqward-tls
has default 'kind: Deployment'
has default 'kind: Service'
has default 'kind: PodDisruptionBudget'
has default 'runAsNonRoot: true'
has default 'readOnlyRootFilesystem: true'
has default 'allowPrivilegeEscalation: false'
has default '- ALL'
has default 'automountServiceAccountToken: false'
has default 'image: "registry.example/pqward:0.5.0"'
# Health is asked of the proxy itself, on loopback inside the container.
[ "$(grep -c -- '- healthcheck' "$work/default.yaml")" -eq 3 ] \
  || fail "default: startup, readiness and liveness probes must all use pqward healthcheck"
grep -q '^admin_listen = "127.0.0.1:9090"$' "$work/default.toml" \
  || fail "default: the admin port must stay on loopback unless metrics are exposed"
has_not default 'client_ca'

echo "== inbound, client certificates and a TLS upstream"
render mtls "${base[@]}" --set upstream=https://app.default.svc:8443 \
  --set tls.secretName=pqward-tls --set policy=require \
  --set clientCa.secretName=pqward-client-ca \
  --set upstreamTls.caSecretName=pqward-upstream-ca \
  --set upstreamTls.clientCertSecretName=pqward-upstream-client \
  --set limits.max_connections=5000 --set limits.idle_timeout_secs=30
grep -q '^client_ca = "/etc/pqward/client-ca/ca.pem"$' "$work/mtls.toml" || fail "mtls: client_ca"
grep -q '^policy = "require"$' "$work/mtls.toml" || fail "mtls: policy"
grep -q '^client_cert = "/etc/pqward/upstream-client/tls.crt"$' "$work/mtls.toml" || fail "mtls: client_cert"
grep -q '^max_connections = 5000$' "$work/mtls.toml" || fail "mtls: limits"
has mtls 'secretName: pqward-client-ca'
has mtls 'secretName: pqward-upstream-client'

echo "== inbound, pinned upstream and exposed metrics"
render pinned "${base[@]}" --set upstream=https://app.default.svc:8443 \
  --set tls.secretName=pqward-tls --set metrics.expose=true \
  --set upstreamTls.pin=sha256:0000000000000000000000000000000000000000000000000000000000000000
grep -q '^admin_listen = "0.0.0.0:9090"$' "$work/pinned.toml" || fail "pinned: admin_listen"
has pinned 'prometheus.io/scrape: "true"'

echo "== inbound, development certificate"
render dev "${base[@]}" --set devCert=true
grep -q '^dev_cert = true$' "$work/dev.toml" || fail "dev: dev_cert"

echo "== outbound: a configuration for a sidecar, and nothing that runs by itself"
mode=outbound
render outbound --set image.repository=registry.example/pqward --set mode=outbound \
  --set upstream=https://orders.partner.example --set policy=require \
  --set upstreamTls.caSecretName=pqward-upstream-ca \
  --set upstreamTls.clientCertSecretName=pqward-upstream-client
has outbound 'kind: ConfigMap'
has_not outbound 'kind: Deployment'
has_not outbound 'kind: Service'
grep -q '^listen = "127.0.0.1:8080"$' "$work/outbound.toml" || fail "outbound: listen"

echo "== mistakes are refused with a reason"
refused() {
  local why="$1"; shift
  if helm template demo "$chart" "$@" > "$work/refused.out" 2>&1; then
    fail "rendered although $why"
  fi
  grep -q "$why" "$work/refused.out" || fail "refused, but without saying: $why
$(cat "$work/refused.out")"
  echo "ok: refused: $why"
}
refused "image.repository is required" --set upstream=http://app:8080 --set tls.secretName=pqward-tls
refused "upstream is required" --set image.repository=r/q --set tls.secretName=pqward-tls
refused "tls.secretName is required" "${base[@]}"
refused "not both" "${base[@]}" --set tls.secretName=pqward-tls --set devCert=true
refused "mode must be" "${base[@]}" --set tls.secretName=pqward-tls --set mode=sideways
refused "policy must be" "${base[@]}" --set tls.secretName=pqward-tls --set policy=maybe
refused "clientCa applies to inbound mode" --set image.repository=r/q --set mode=outbound \
  --set upstream=https://x.example --set clientCa.secretName=ca

echo "helm chart: all checks passed"
