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
{{- printf "%s-data-0" (include "idunio-vault.fullname" .) }}
{{- end }}

{{- define "idunio-vault.image" -}}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default "latest") }}
{{- end }}
{{- end }}

{{- define "idunio-vault.tlsEnabled" -}}
{{- and .Values.tls.enabled (or .Values.tls.existingSecretName .Values.tls.certManager.enabled) }}
{{- end }}

{{- define "idunio-vault.environment" -}}
- name: VAULT_LISTEN_ADDR
  value: {{ .Values.vault.listenAddr | quote }}
- name: VAULT_DATA_DIR
  value: {{ .Values.vault.dataDir | quote }}
- name: VAULT_MASTER_KEYS_FILE
  value: /etc/idunio-vault/secrets/master-keys
- name: VAULT_ACCESS_TOKENS_FILE
  value: /etc/idunio-vault/secrets/access-tokens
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
{{- if .Values.accessTokenScopes }}
- name: VAULT_ACCESS_TOKEN_SCOPES
  value: {{ .Values.accessTokenScopes | quote }}
{{- end }}
- name: VAULT_RATE_LIMIT_PER_SECOND
  value: {{ .Values.rateLimitPerSecond | quote }}
- name: VAULT_ACCESS_LOG_RETENTION_DAYS
  value: {{ .Values.accessLogRetentionDays | quote }}
- name: VAULT_BACKUP_REQUEST_TIMEOUT
  value: {{ .Values.backupRequestTimeout | quote }}
{{- if .Values.vault.allowPlaintextHttp }}
- name: VAULT_ALLOW_PLAINTEXT_HTTP
  value: "true"
{{- end }}
{{- if include "idunio-vault.tlsEnabled" . }}
- name: VAULT_TLS_CERT_FILE
  value: /etc/idunio-vault/tls/tls.crt
- name: VAULT_TLS_KEY_FILE
  value: /etc/idunio-vault/tls/tls.key
{{- end }}
{{- end }}

{{- define "idunio-vault.volumes" -}}
- name: tmp
  emptyDir:
    medium: Memory
    sizeLimit: {{ .Values.tmpVolume.sizeLimit }}
- name: secrets
  secret:
    secretName: {{ .Values.existingSecret.name }}
    defaultMode: 0440
    items:
      - key: {{ .Values.existingSecret.masterKeysKey }}
        path: master-keys
      - key: {{ .Values.existingSecret.accessTokensKey }}
        path: access-tokens
{{- if include "idunio-vault.tlsEnabled" . }}
- name: tls
  secret:
    secretName: {{ .Values.tls.existingSecretName }}
    defaultMode: 0440
{{- end }}
{{- end }}

{{- define "idunio-vault.volumeMounts" -}}
- name: tmp
  mountPath: /tmp
- name: secrets
  mountPath: /etc/idunio-vault/secrets
  readOnly: true
{{- if include "idunio-vault.tlsEnabled" . }}
- name: tls
  mountPath: /etc/idunio-vault/tls
  readOnly: true
{{- end }}
{{- end }}
