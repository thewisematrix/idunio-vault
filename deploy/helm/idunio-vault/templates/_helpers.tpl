{{- define "idunio-vault.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "idunio-vault.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "idunio-vault.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "idunio-vault.selectorLabels" -}}
app.kubernetes.io/name: {{ include "idunio-vault.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "idunio-vault.labels" -}}
{{ include "idunio-vault.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/part-of: idunio-vault
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ include "idunio-vault.chart" . }}
{{- end }}

{{- define "idunio-vault.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "idunio-vault.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "idunio-vault.dataVolumeClaimName" -}}
{{- printf "%s-idunio-vault-0" (include "idunio-vault.fullname" .) }}
{{- end }}

{{- define "idunio-vault.environment" -}}
- name: VAULT_LISTEN_ADDR
  value: {{ .Values.vault.listenAddr | quote }}
- name: VAULT_DATA_DIR
  value: {{ .Values.vault.dataDir | quote }}
- name: VAULT_MASTER_KEYS
  valueFrom:
    secretKeyRef:
      name: {{ .Values.existingSecret.name }}
      key: {{ .Values.existingSecret.masterKeysKey }}
- name: VAULT_ACCESS_TOKENS
  valueFrom:
    secretKeyRef:
      name: {{ .Values.existingSecret.name }}
      key: {{ .Values.existingSecret.accessTokensKey }}
- name: VAULT_BACKUP_URL
  value: {{ .Values.backup.url | quote }}
{{- if .Values.backup.endpoint }}
- name: VAULT_BACKUP_ENDPOINT
  value: {{ .Values.backup.endpoint | quote }}
{{- end }}
{{- if .Values.backup.region }}
- name: VAULT_BACKUP_REGION
  value: {{ .Values.backup.region | quote }}
{{- end }}
{{- if .Values.tls.enabled }}
- name: VAULT_TLS_CERT_FILE
  value: /etc/idunio-vault/tls/tls.crt
- name: VAULT_TLS_KEY_FILE
  value: /etc/idunio-vault/tls/tls.key
{{- end }}
{{- end }}

{{- define "idunio-vault.containerSecurityContext" -}}
{{- toYaml .Values.containerSecurityContext }}
{{- end }}
