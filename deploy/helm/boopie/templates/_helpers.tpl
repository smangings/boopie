{{/* Names, labels, and the pieces both pods share. */}}

{{- define "boopie.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 50 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 50 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 50 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "boopie.labels" -}}
app.kubernetes.io/name: {{ default .Chart.Name .Values.nameOverride }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{/* Selector labels. Call with (dict "root" $ "component" "broker"). */}}
{{- define "boopie.selector" -}}
app.kubernetes.io/name: {{ default .root.Chart.Name .root.Values.nameOverride }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "boopie.image" -}}
{{- if .Values.image.digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.image.digest) -}}
{{- fail "image.digest must be sha256: and 64 hex digits" -}}
{{- end -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else if eq .Values.image.allowUnpinnedTag true -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) -}}
{{- else -}}
{{- fail "image.digest is required; verify the release image first (image.allowUnpinnedTag is for development only)" -}}
{{- end -}}
{{- end -}}

{{/* The host of an origin. Call with (dict "name" "broker.origin" "origin" .Values.broker.origin). */}}
{{- define "boopie.originHost" -}}
{{- if not (regexMatch "^https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$" (.origin | toString)) -}}
{{- fail (printf "%s must be https:// plus a lowercase host and optional :port, with no path or trailing /" .name) -}}
{{- end -}}
{{- index (splitList ":" (trimPrefix "https://" .origin)) 0 -}}
{{- end -}}

{{- define "boopie.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
privileged: false
capabilities:
  drop: ["ALL"]
{{- end -}}

{{- define "boopie.podSecurity" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
# The login gate runs as another user and reaches the unix socket through
# this group, which the socket volume is set to.
fsGroup: 65532
fsGroupChangePolicy: OnRootMismatch
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{/*
Copy each credential out of the Secret volume, where every key is a symlink
into ..data, to a memory volume: regular files owned by this uid, mode 0400.
Both binaries refuse a symlinked or group-readable credential. Then lock the
state directory to mode 0700.
Call with (dict "root" $ "private" "/run/..." "state" "/var/lib/.../state" "secret" "name").
*/}}
{{- define "boopie.prepare" -}}
- name: prepare
  image: {{ include "boopie.image" .root }}
  imagePullPolicy: {{ .root.Values.image.pullPolicy }}
  command: ["/bin/sh", "-ec"]
  args:
    - |
      umask 077
      find {{ .private }} -mindepth 1 -delete
      for f in /credentials/*; do
        [ -f "$f" ] || continue
        cat -- "$f" > "{{ .private }}/${f##*/}"
        chmod 0400 "{{ .private }}/${f##*/}"
      done
      mkdir -p {{ .state }}
      chmod -R go= {{ .state }}
  securityContext:
    {{- include "boopie.containerSecurity" . | nindent 4 }}
  volumeMounts:
    {{- if .secret }}
    - name: credentials
      mountPath: /credentials
      readOnly: true
    {{- end }}
    - name: private
      mountPath: {{ .private }}
    - name: data
      mountPath: {{ dir .state }}
{{- end -}}

{{/*
The login gate sidecar. Call with (dict "root" $ "socketDir" "/run/..." "socket" "/run/.../web.sock").
*/}}
{{- define "boopie.loginGate" -}}
- name: login-gate
  image: {{ .root.Values.loginGate.image }}
  imagePullPolicy: {{ .root.Values.image.pullPolicy }}
  {{- with .root.Values.loginGate.args }}
  args:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  env:
    - name: LOGIN_GATE_SOCKET
      value: {{ .socket | quote }}
    - name: LOGIN_GATE_PORT
      value: {{ .root.Values.loginGate.port | quote }}
    - name: XDG_CONFIG_HOME
      value: /config
    - name: XDG_DATA_HOME
      value: /data
  envFrom:
    - secretRef:
        name: {{ required "loginGate.envSecret is required: a Secret with the gate's approver settings" .root.Values.loginGate.envSecret }}
  ports:
    - name: http
      containerPort: {{ .root.Values.loginGate.port }}
  readinessProbe:
    httpGet:
      path: /healthz
      port: http
    periodSeconds: 10
  livenessProbe:
    tcpSocket:
      port: http
    periodSeconds: 30
  securityContext:
    {{- include "boopie.containerSecurity" . | nindent 4 }}
    runAsUser: 65533
    runAsGroup: 65533
  {{- with .root.Values.loginGate.resources }}
  resources:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  volumeMounts:
    - name: socket
      mountPath: {{ .socketDir }}
    - name: login-gate-config
      mountPath: /etc/login-gate
      readOnly: true
    - name: login-gate-config-home
      mountPath: /config
    - name: login-gate-data
      mountPath: /data
{{- end -}}

{{- define "boopie.loginGateVolumes" -}}
- name: socket
  emptyDir: {}
- name: login-gate-config
  configMap:
    name: {{ include "boopie.fullname" . }}-login-gate
- name: login-gate-config-home
  emptyDir: {}
- name: login-gate-data
  emptyDir: {}
{{- end -}}

{{- define "boopie.podCommon" -}}
automountServiceAccountToken: false
serviceAccountName: {{ include "boopie.fullname" . }}
enableServiceLinks: false
securityContext:
  {{- include "boopie.podSecurity" . | nindent 2 }}
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.affinity }}
affinity:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{/* The default login gate: Caddy basic auth, as in deploy/Caddyfile. */}}
{{- define "boopie.defaultGateConfig" -}}
# Login gate in front of one unix socket. TLS ends at the ingress.
{
	# No admin API: every container in the pod shares localhost.
	admin off
	auto_https off
	servers {
		protocols h1
	}
}

:{$LOGIN_GATE_PORT} {
	# Open for probes and monitoring. It only reports whether the relay is
	# connected (broker) or the proxy is up (console).
	@health path /healthz
	handle @health {
		reverse_proxy unix/{$LOGIN_GATE_SOCKET}
	}

	handle {
		basic_auth {
			{$AAC_APPROVER_EMAIL} {$AAC_APPROVER_HASH}
		}
		reverse_proxy unix/{$LOGIN_GATE_SOCKET} {
			# Replaces any client-supplied value. The username is the
			# approver identity in the audit log.
			header_up X-Approver-Email {http.auth.user.id}
		}
	}
}
{{- end -}}
