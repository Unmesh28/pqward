{{- define "quantumkit.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "quantumkit.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "quantumkit.selectorLabels" -}}
app.kubernetes.io/name: {{ include "quantumkit.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "quantumkit.labels" -}}
{{ include "quantumkit.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "quantumkit.image" -}}
{{- $repository := required "image.repository is required: QuantumKit does not publish an image. Build deploy/docker/Dockerfile, push it to your registry and name it here." .Values.image.repository -}}
{{- printf "%s:%s" $repository (.Values.image.tag | default .Chart.AppVersion) -}}
{{- end -}}

{{/* Stops the render with a reason when the values contradict each other. */}}
{{- define "quantumkit.validate" -}}
{{- if not (has .Values.mode (list "inbound" "outbound")) -}}
{{- fail (printf "mode must be inbound or outbound, not %q" (toString .Values.mode)) -}}
{{- end -}}
{{- if not (has .Values.policy (list "prefer" "require")) -}}
{{- fail (printf "policy must be prefer or require, not %q" (toString .Values.policy)) -}}
{{- end -}}
{{- $_ := required "upstream is required: the address to forward to, for example http://my-app.default.svc.cluster.local:8080" .Values.upstream -}}
{{- if eq .Values.mode "inbound" -}}
{{- if and .Values.devCert .Values.tls.secretName -}}
{{- fail "give tls.secretName or devCert, not both" -}}
{{- end -}}
{{- if not (or .Values.devCert .Values.tls.secretName) -}}
{{- fail "tls.secretName is required: a kubernetes.io/tls Secret with the certificate clients will see. For a trial, set devCert=true instead." -}}
{{- end -}}
{{- else -}}
{{- if .Values.clientCa.secretName -}}
{{- fail "clientCa applies to inbound mode. To present a certificate to the remote service, use upstreamTls.clientCertSecretName." -}}
{{- end -}}
{{- end -}}
{{- if and .Values.upstreamTls.caSecretName .Values.upstreamTls.pin -}}
{{- fail "give upstreamTls.caSecretName or upstreamTls.pin, not both" -}}
{{- end -}}
{{- end -}}

{{/* The proxy configuration file. */}}
{{- define "quantumkit.config" -}}
version = 1
mode = {{ .Values.mode | quote }}
{{- if eq .Values.mode "inbound" }}
listen = "0.0.0.0:8443"
{{- else }}
listen = "127.0.0.1:8080"
{{- end }}
admin_listen = "{{ ternary "0.0.0.0" "127.0.0.1" .Values.metrics.expose }}:{{ .Values.metrics.port }}"
upstream = {{ .Values.upstream | quote }}
policy = {{ .Values.policy | quote }}
{{- if eq .Values.mode "inbound" }}
{{- if .Values.devCert }}
dev_cert = true
{{- else }}
cert = "/etc/quantumkit/tls/tls.crt"
key = "/etc/quantumkit/tls/tls.key"
{{- end }}
{{- if .Values.clientCa.secretName }}
client_ca = "/etc/quantumkit/client-ca/{{ .Values.clientCa.key }}"
{{- end }}
{{- end }}
{{- if or .Values.upstreamTls.caSecretName .Values.upstreamTls.pin .Values.upstreamTls.clientCertSecretName }}

[upstream_tls]
{{- if .Values.upstreamTls.caSecretName }}
ca = "/etc/quantumkit/upstream-ca/{{ .Values.upstreamTls.caKey }}"
{{- end }}
{{- if .Values.upstreamTls.pin }}
pin = {{ .Values.upstreamTls.pin | quote }}
{{- end }}
{{- if .Values.upstreamTls.clientCertSecretName }}
client_cert = "/etc/quantumkit/upstream-client/tls.crt"
client_key = "/etc/quantumkit/upstream-client/tls.key"
{{- end }}
{{- end }}
{{- if .Values.limits }}

[limits]
{{- range $name, $value := .Values.limits }}
{{ $name }} = {{ int64 $value }}
{{- end }}
{{- end }}
{{- end -}}

{{/* The proxy container: used by the Deployment, and shown in the notes for outbound mode. */}}
{{- define "quantumkit.container" -}}
name: quantumkit
image: {{ include "quantumkit.image" . | quote }}
imagePullPolicy: {{ .Values.image.pullPolicy }}
args:
  - proxy
  - --config
  - /etc/quantumkit/config/proxy.toml
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  runAsGroup: 65532
  readOnlyRootFilesystem: true
  allowPrivilegeEscalation: false
  capabilities:
    drop:
      - ALL
  seccompProfile:
    type: RuntimeDefault
{{- if or (eq .Values.mode "inbound") .Values.metrics.expose }}
ports:
  {{- if eq .Values.mode "inbound" }}
  - name: https
    containerPort: 8443
    protocol: TCP
  {{- end }}
  {{- if .Values.metrics.expose }}
  - name: metrics
    containerPort: {{ .Values.metrics.port }}
    protocol: TCP
  {{- end }}
{{- end }}
startupProbe:
  exec:
    command:
      - /quantumkit
      - healthcheck
      - --admin
      - 127.0.0.1:{{ .Values.metrics.port }}
  periodSeconds: 2
  failureThreshold: 30
readinessProbe:
  exec:
    command:
      - /quantumkit
      - healthcheck
      - --admin
      - 127.0.0.1:{{ .Values.metrics.port }}
  periodSeconds: 10
  timeoutSeconds: 5
livenessProbe:
  exec:
    command:
      - /quantumkit
      - healthcheck
      - --admin
      - 127.0.0.1:{{ .Values.metrics.port }}
  periodSeconds: 30
  timeoutSeconds: 5
resources:
  {{- toYaml .Values.resources | nindent 2 }}
volumeMounts:
  - name: config
    mountPath: /etc/quantumkit/config
    readOnly: true
  {{- if and (eq .Values.mode "inbound") .Values.tls.secretName }}
  - name: tls
    mountPath: /etc/quantumkit/tls
    readOnly: true
  {{- end }}
  {{- if .Values.clientCa.secretName }}
  - name: client-ca
    mountPath: /etc/quantumkit/client-ca
    readOnly: true
  {{- end }}
  {{- if .Values.upstreamTls.caSecretName }}
  - name: upstream-ca
    mountPath: /etc/quantumkit/upstream-ca
    readOnly: true
  {{- end }}
  {{- if .Values.upstreamTls.clientCertSecretName }}
  - name: upstream-client
    mountPath: /etc/quantumkit/upstream-client
    readOnly: true
  {{- end }}
{{- end -}}

{{/* The volumes the container mounts. */}}
{{- define "quantumkit.volumes" -}}
- name: config
  configMap:
    name: {{ include "quantumkit.fullname" . }}
{{- if and (eq .Values.mode "inbound") .Values.tls.secretName }}
- name: tls
  secret:
    secretName: {{ .Values.tls.secretName }}
    defaultMode: 0400
{{- end }}
{{- if .Values.clientCa.secretName }}
- name: client-ca
  secret:
    secretName: {{ .Values.clientCa.secretName }}
    defaultMode: 0444
{{- end }}
{{- if .Values.upstreamTls.caSecretName }}
- name: upstream-ca
  secret:
    secretName: {{ .Values.upstreamTls.caSecretName }}
    defaultMode: 0444
{{- end }}
{{- if .Values.upstreamTls.clientCertSecretName }}
- name: upstream-client
  secret:
    secretName: {{ .Values.upstreamTls.clientCertSecretName }}
    defaultMode: 0400
{{- end }}
{{- end -}}
