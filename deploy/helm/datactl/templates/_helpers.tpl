{{- define "datactl.name" -}}{{ .Release.Name }}{{- end -}}
{{- define "datactl.image" -}}{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}{{- end -}}
{{- define "datactl.labels" -}}
app.kubernetes.io/name: datactl
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}
{{- define "datactl.selector" -}}
app.kubernetes.io/name: datactl
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- /* Pod and container settings of the Kubernetes "restricted" Pod Security Standard. */ -}}
{{- define "datactl.podSecurity" -}}
securityContext:
  runAsNonRoot: true
  runAsUser: {{ .Values.podSecurityUser }}
  runAsGroup: {{ .Values.podSecurityUser }}
  # Secret files are then root-owned with this group and mode 0440, which the program accepts for
  # its key files (owned by root, our group, no bit for others, group cannot write).
  fsGroup: {{ .Values.podSecurityUser }}
  fsGroupChangePolicy: OnRootMismatch
  seccompProfile:
    type: RuntimeDefault
{{- end -}}
{{- define "datactl.containerSecurity" -}}
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  runAsNonRoot: true
  capabilities:
    drop: ["ALL"]
{{- end -}}
{{- define "datactl.dbSecret" -}}{{ .Release.Name }}-db{{- end -}}
{{- define "datactl.rootKeySecret" -}}{{ .Values.rootKey.existingSecret | default (printf "%s-root-key" .Release.Name) }}{{- end -}}
{{- /* Environment that gives a container the database addresses. */ -}}
{{- define "datactl.dbEnv" -}}
{{- if eq .Values.database.mode "bundled" }}
- name: APP_PASSWORD
  valueFrom: {secretKeyRef: {name: {{ include "datactl.dbSecret" . }}, key: app-password}}
- name: OWNER_PASSWORD
  valueFrom: {secretKeyRef: {name: {{ include "datactl.dbSecret" . }}, key: owner-password}}
- name: DATACTL_DATABASE_URL
  value: "postgres://datactl_app:$(APP_PASSWORD)@{{ .Release.Name }}-postgresql:5432/datactl?sslmode=disable"
- name: DATACTL_DATABASE_OWNER_URL
  value: "postgres://datactl_owner:$(OWNER_PASSWORD)@{{ .Release.Name }}-postgresql:5432/datactl?sslmode=disable"
{{- else }}
- name: DATACTL_DATABASE_URL
  valueFrom: {secretKeyRef: {name: {{ required "database.external.existingSecret is required when database.mode is external" .Values.database.external.existingSecret }}, key: url}}
{{- if .Values.database.external.migrate }}
- name: DATACTL_DATABASE_OWNER_URL
  valueFrom: {secretKeyRef: {name: {{ .Values.database.external.existingSecret }}, key: owner-url}}
{{- end }}
{{- end }}
{{- end -}}
{{- define "datactl.serverScheme" -}}{{ if .Values.server.tls.secretName }}https{{ else }}http{{ end }}{{- end -}}
{{- /* Where the server of this release is reached. Without one, whoever needs it has to be told. */ -}}
{{- define "datactl.ownServerUrl" -}}{{ if .Values.server.enabled }}{{ printf "%s://%s-server:%d" (include "datactl.serverScheme" .) (include "datactl.name" .) (int .Values.server.service.port) }}{{ end }}{{- end -}}
{{- define "datactl.serverUrl" -}}{{ required "gateway.serverUrl is required when server.enabled is false: the address of the datactl server" (.Values.gateway.serverUrl | default (include "datactl.ownServerUrl" .)) }}{{- end -}}
{{- define "datactl.workerServerUrl" -}}{{ required "worker.serverUrl is required when server.enabled is false: the address of the datactl server" (.Values.worker.serverUrl | default (include "datactl.ownServerUrl" .)) }}{{- end -}}
