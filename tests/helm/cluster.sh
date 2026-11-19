#!/usr/bin/env bash
# Installs the Helm chart into a real Kubernetes and checks that it works:
#   1. the proxy starts as the chart deploys it, and a scan from inside the
#      cluster sees post-quantum key exchange and a post-quantum certificate;
#   2. with client certificates switched on, the proxy's own `doctor` observes a
#      client without one being turned away;
#   3. an application with an outbound pqward beside it, set up as the chart's
#      notes say, reaches the inbound one, each proving who it is to the other.
#
# The cluster is a throwaway single-node k3s inside one Docker container, removed
# at the end. Needs: docker, helm, kubectl, cargo.
set -euo pipefail
cd "$(dirname "$0")/../.."

K3S_IMAGE="rancher/k3s:v1.31.4-k3s1"
# The same pinned nginx the interop tests use: an application to put the proxy
# in front of, and (it ships curl) a client to send a request with.
APP_SOURCE="nginx@sha256:901e593c95dc85f5a729f5765516321366ef4ac401821431d408897e95287d0a"

cluster=pqward-helm-test
image=pqward:helm-test
app_image=pqward-helm-test-app:1
chart=deploy/helm/pqward
work="$(mktemp -d)"

cleanup() {
  status=$?
  if [ "$status" -ne 0 ] && [ -n "${KUBECONFIG:-}" ]; then
    echo "---- state at failure ----" >&2
    kubectl get pods -A -o wide >&2 2>/dev/null || true
    kubectl describe pods -l app.kubernetes.io/name=pqward 2>/dev/null | tail -40 >&2 || true
    kubectl logs -l app.kubernetes.io/name=pqward --tail=20 >&2 2>/dev/null || true
  fi
  docker rm -f "$cluster" >/dev/null 2>&1 || true
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

echo "== build the image and the tool"
docker build -q -f deploy/docker/Dockerfile -t "$image" . >/dev/null
cargo build -q --locked -p pqward
tool=target/debug/pqward
docker pull -q "$APP_SOURCE" >/dev/null
docker tag "$APP_SOURCE" "$app_image"

echo "== start a throwaway cluster"
docker rm -f "$cluster" >/dev/null 2>&1 || true
docker run -d --name "$cluster" --privileged --tmpfs /run --tmpfs /var/run \
  -p 127.0.0.1:16443:6443 "$K3S_IMAGE" server \
  --disable=traefik --disable=metrics-server --disable=servicelb --tls-san=127.0.0.1 >/dev/null
for _ in $(seq 1 60); do
  docker exec "$cluster" test -s /etc/rancher/k3s/k3s.yaml 2>/dev/null && break
  sleep 2
done
docker exec "$cluster" cat /etc/rancher/k3s/k3s.yaml \
  | sed 's#https://127.0.0.1:6443#https://127.0.0.1:16443#' > "$work/kubeconfig"
chmod 600 "$work/kubeconfig"
export KUBECONFIG="$work/kubeconfig"
for _ in $(seq 1 60); do
  kubectl get serviceaccount default >/dev/null 2>&1 \
    && kubectl get nodes 2>/dev/null | grep -q ' Ready ' && break
  sleep 2
done
kubectl wait --for=condition=Ready node --all --timeout=120s >/dev/null
# Cluster DNS must be up before anything resolves a Service name.
kubectl -n kube-system rollout status deployment/coredns --timeout=180s >/dev/null

echo "== load the images into the cluster"
# One platform only: an image index that lists platforms whose layers are not
# on this machine cannot be imported.
case "$(docker info --format '{{.Architecture}}')" in
  aarch64 | arm64) platform=linux/arm64 ;;
  *) platform=linux/amd64 ;;
esac
for loaded in "$image" "$app_image"; do
  docker save --platform "$platform" "$loaded" \
    | docker exec -i "$cluster" ctr images import --platform "$platform" - >/dev/null
done

echo "== an application, and certificates from pqward pki"
kubectl apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: app}
spec:
  replicas: 1
  selector: {matchLabels: {app: app}}
  template:
    metadata: {labels: {app: app}}
    spec:
      containers:
        - name: app
          image: $app_image
          imagePullPolicy: Never
          ports: [{containerPort: 80}]
---
apiVersion: v1
kind: Service
metadata: {name: app}
spec:
  selector: {app: app}
  ports: [{port: 80, targetPort: 80}]
EOF
kubectl rollout status deployment/app --timeout=120s >/dev/null

"$tool" pki init --dir "$work/pki" >/dev/null
"$tool" pki issue --dir "$work/pki" --out "$work/pki/server" \
  --name demo-pqward.default.svc --name demo-pqward.default.svc.cluster.local >/dev/null
"$tool" pki issue --dir "$work/pki" --out "$work/pki/client" --name helm-test-client --client >/dev/null
kubectl create secret tls pqward-tls --cert "$work/pki/server.pem" --key "$work/pki/server.key" >/dev/null
kubectl create secret generic pqward-ca --from-file=ca.pem="$work/pki/ca.pem" >/dev/null
kubectl create secret tls pqward-client --cert "$work/pki/client.pem" --key "$work/pki/client.key" >/dev/null

common=(--set image.repository=pqward --set image.tag=helm-test --set image.pullPolicy=Never)
inbound=("${common[@]}" --set upstream=http://app.default.svc.cluster.local:80
  --set tls.secretName=pqward-tls --set policy=require)

echo "== 1. install the chart"
helm install demo "$chart" "${inbound[@]}" --wait --timeout 180s >/dev/null
[ "$(kubectl get deployment demo-pqward -o jsonpath='{.status.readyReplicas}')" = 2 ] \
  || fail "the proxy's two replicas are not ready"
echo "ok: two replicas are ready (their probes are pqward healthcheck)"

kubectl run pqward-scan --restart=Never --image="$image" --image-pull-policy=Never -- \
  scan demo-pqward.default.svc:443 >/dev/null
kubectl wait --for=jsonpath='{.status.phase}'=Succeeded pod/pqward-scan --timeout=90s >/dev/null \
  || { kubectl logs pqward-scan >&2 || true; fail "the scan inside the cluster did not report every target protected"; }
scan="$(kubectl logs pqward-scan)"
echo "$scan" | grep -q 'Recorded-traffic protection   YES' || fail "scan: $scan"
echo "$scan" | grep -q 'Future-impersonation safety   YES       certificate is ML-DSA-65' || fail "scan: $scan"
echo "ok: a scan from inside the cluster reports YES on both questions"

started="$(kubectl logs deployment/demo-pqward | grep '"event":"started"' | head -1)"
echo "$started" | grep -q '"policy":"require"' || fail "started: $started"
if kubectl logs deployment/demo-pqward | grep -q 'readable by other users'; then
  echo "note: the proxy warns that its key file is group-readable, as the chart's notes say"
else
  echo "note: no key-file permission warning in this cluster"
fi

echo "== 2. require client certificates"
helm upgrade demo "$chart" "${inbound[@]}" --set clientCa.secretName=pqward-ca --wait --timeout 180s >/dev/null
doctor="$(kubectl exec deployment/demo-pqward -- /pqward doctor --config /etc/pqward/config/proxy.toml || true)"
echo "$doctor" | grep -q 'OK    clients must present a certificate issued by an authority in' || fail "doctor: $doctor"
echo "$doctor" | grep -q 'OK    a connection without a client certificate was turned away (observed)' || fail "doctor: $doctor"
echo "$doctor" | grep -q '^FAIL' && fail "doctor: $doctor"
echo "ok: doctor, run in the pod, observed a client without a certificate being turned away"

echo "== 3. an application with an outbound pqward beside it"
helm install demo-out "$chart" "${common[@]}" --set mode=outbound --set policy=require \
  --set upstream=https://demo-pqward.default.svc:443 \
  --set upstreamTls.caSecretName=pqward-ca --set upstreamTls.clientCertSecretName=pqward-client >/dev/null
kubectl get deployment demo-out-pqward >/dev/null 2>&1 && fail "outbound mode must not deploy anything by itself"
# The container and volumes below are the ones the chart's notes print.
kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: client}
spec:
  securityContext: {fsGroup: 65532}
  containers:
    - name: app
      image: $app_image
      imagePullPolicy: Never
    - name: pqward
      image: $image
      imagePullPolicy: Never
      args: [proxy, --config, /etc/pqward/config/proxy.toml]
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities: {drop: [ALL]}
      readinessProbe:
        exec: {command: [/pqward, healthcheck, --admin, "127.0.0.1:9090"]}
        periodSeconds: 2
      volumeMounts:
        - {name: config, mountPath: /etc/pqward/config, readOnly: true}
        - {name: upstream-ca, mountPath: /etc/pqward/upstream-ca, readOnly: true}
        - {name: upstream-client, mountPath: /etc/pqward/upstream-client, readOnly: true}
  volumes:
    - name: config
      configMap: {name: demo-out-pqward}
    - name: upstream-ca
      secret: {secretName: pqward-ca, defaultMode: 0444}
    - name: upstream-client
      secret: {secretName: pqward-client, defaultMode: 0400}
EOF
kubectl wait --for=condition=Ready pod/client --timeout=120s >/dev/null \
  || fail "the application pod with its sidecar did not become ready"
body="$(kubectl exec client -c app -- curl -sS --max-time 10 http://127.0.0.1:8080/)"
echo "$body" | grep -q 'Welcome to nginx' || fail "the request through both proxies did not reach the application: $body"
echo "ok: application -> outbound pqward -> inbound pqward -> application, answered"

sidecar="$(kubectl logs client -c pqward)"
echo "$sidecar" | grep '"event":"upstream_connection"' | grep -q '"group":"X25519MLKEM768"' \
  || fail "sidecar log: $sidecar"
front="$(kubectl logs -l app.kubernetes.io/instance=demo --tail=-1)"
echo "$front" | grep '"event":"connection"' | grep '"client_cert":"CN=helm-test-client"' \
  | grep -q '"post_quantum":true' || fail "inbound log has no post-quantum connection from the sidecar: $front"
echo "ok: the inbound proxy logged the sidecar by its certificate, over X25519MLKEM768"

# And without a certificate, nothing gets through.
kubectl run anon --restart=Never --image="$app_image" --image-pull-policy=Never --command -- \
  curl -sk --max-time 10 -o /dev/null -w '%{http_code}' https://demo-pqward.default.svc:443/ >/dev/null
kubectl wait --for=jsonpath='{.status.phase}'=Failed pod/anon --timeout=60s >/dev/null \
  || fail "a client without a certificate was served: $(kubectl logs anon)"
echo "ok: a client without a certificate is refused"

echo "helm chart in a real cluster: all checks passed"
