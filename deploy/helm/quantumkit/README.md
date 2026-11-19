# QuantumKit Helm chart

Runs the QuantumKit proxy in front of a Service, so its clients get post-quantum key exchange.

QuantumKit does not publish a container image. Build `deploy/docker/Dockerfile` from the repository root and push it to your own registry:

```sh
docker build -f deploy/docker/Dockerfile -t registry.example/quantumkit:0.5.0 .
docker push registry.example/quantumkit:0.5.0
```

Then:

```sh
kubectl create secret tls app-tls --cert fullchain.pem --key privkey.pem
helm install quantumkit deploy/helm/quantumkit \
    --set image.repository=registry.example/quantumkit \
    --set upstream=http://my-app.default.svc.cluster.local:8080 \
    --set tls.secretName=app-tls
```

`values.yaml` describes every setting. The ones most installs touch:

| Value | Meaning |
|---|---|
| `image.repository` | Where you pushed the image. Required. |
| `upstream` | The application to forward to. Required. |
| `tls.secretName` | A `kubernetes.io/tls` Secret with the certificate clients see. Required, unless `devCert` is set for a trial. |
| `policy` | `prefer` (default) serves older clients and counts them; `require` turns them away. |
| `clientCa.secretName` | Serve only clients with a certificate from the authority in this Secret (key `ca.pem`). |
| `upstreamTls.*` | How an `https://` upstream is trusted, and the certificate presented to it. |
| `metrics.expose` | Let Prometheus scrape the admin port. It has no authentication: restrict it with a NetworkPolicy. |
| `mode` | `outbound` installs only the configuration and prints the sidecar container to add to your application's pod. |

The pod runs as user 65532 with a read-only root file system and no capabilities, and does not mount a service account token. Its probes run `quantumkit healthcheck`.

## Renewing certificates

The proxy reads its certificates when it starts, and changing a Secret does not restart the pods. After you renew a certificate or replace the client authority in a Secret:

```sh
kubectl rollout restart deployment/<release>-quantumkit
```

Certificates from `quantumkit pki` last 90 days by default. A pod that is still running with an expired one is refused by its clients or by its upstream. `quantumkit doctor`, run in the pod, says how long the upstream client certificate and the listener's certificate have left.

Two things you will see:

- At start the proxy logs one warning that its private key file is readable by a group. Kubernetes mounts Secrets that way for a container that does not run as root; only the pod's own group can read it.
- `kubectl create secret tls` prints "failed to parse private key" for an ML-DSA key made by `quantumkit pki`. The Secret is created and works.

## Checking the chart

`tests/helm/run.sh` lints the chart, renders it in each shape and checks that `quantumkit` accepts the configuration it renders. `tests/helm/cluster.sh` installs it into a throwaway Kubernetes inside Docker and checks it end to end.
