{{- define "agentio.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" -}}
{{- end -}}

{{- define "agentio.sidecarEnabled" -}}
{{- eq .Values.profile "sidecar" -}}
{{- end -}}

{{- define "agentio.gatewayDeployerEnabled" -}}
{{- .Values.agentiod.gatewayDeployer.enabled -}}
{{- end -}}

{{- define "agentio.epeEnabled" -}}
{{- ne .Values.epe.mode "disabled" -}}
{{- end -}}

{{- define "agentio.epeTLSEnabled" -}}
{{- dig "enabled" (eq .Values.epe.mode "managed") .Values.epe.tls -}}
{{- end -}}

{{- define "agentio.epeService" -}}
{{- if eq .Values.epe.mode "managed" -}}
{{- printf "%s.%s.svc.%s" (include "epe.fullname" .) .Release.Namespace .Values.global.clusterDomain -}}
{{- else if eq .Values.epe.mode "external" -}}
{{- .Values.epe.external.address -}}
{{- end -}}
{{- end -}}

{{- define "agentio.epePort" -}}
{{- if eq .Values.epe.mode "managed" -}}
{{- .Values.epe.service.grpcPort -}}
{{- else if eq .Values.epe.mode "external" -}}
{{- .Values.epe.external.port -}}
{{- end -}}
{{- end -}}

{{- define "agentio.epeAddress" -}}
{{- if ne .Values.epe.mode "disabled" -}}
{{- printf "%s:%v" (include "agentio.epeService" .) (include "agentio.epePort" .) -}}
{{- end -}}
{{- end -}}

{{- define "agentio.validate" -}}
{{- if and .Values.agentiod.mitm.subCAEnabled (ne .Values.agentiod.mitm.signMode "SECRET") -}}
{{- fail "agentiod.mitm.subCAEnabled requires signMode=SECRET" -}}
{{- end -}}
{{- if and .Values.egressGateway.enabled (ne (include "gateway.serviceAccountName" .) (include "gateway.fullname" .)) -}}
{{- fail "egressGateway.serviceAccount.name must match the gateway name; set egressGateway.fullnameOverride to rename the gateway and its identity together" -}}
{{- end -}}
{{- if and (eq .Values.profile "ambient") .Values.sandbox.enabled -}}
{{- fail "sandbox.enabled is not supported with profile=ambient; use profile=sidecar" -}}
{{- end -}}
{{- range $name := list "AGENTIO_SANDBOX_MODE" "AGENTIO_SANDBOX_RUNTIMES" -}}
{{- if hasKey $.Values.agentiod.env $name -}}
{{- fail (printf "agentiod.env.%s is managed by sandbox.enabled; remove the env override" $name) -}}
{{- end -}}
{{- end -}}
{{- if hasKey .Values.epe.env "AGENTIO_SANDBOX_MODE" -}}
{{- fail "epe.env.AGENTIO_SANDBOX_MODE is managed by sandbox.enabled; remove the env override" -}}
{{- end -}}
{{- if eq .Values.profile "ambient" }}
{{- range $name := list "AGENTIO_SANDBOX_MODE" "ENABLE_SANDBOX_MANAGER" -}}
{{- if hasKey $.Values.ztunnel.env $name -}}
{{- fail (printf "ztunnel.env.%s is managed by sandbox.enabled; remove the env override" $name) -}}
{{- end -}}
{{- end -}}
{{- end }}
{{- $epeTLS := eq (include "agentio.epeTLSEnabled" .) "true" -}}
{{- if and .Values.epe.tls.gatewaySpiffeIDs (ne .Values.epe.mode "disabled") (or (not $epeTLS) (eq .Values.epe.mode "external")) -}}
{{- fail "epe.tls.gatewaySpiffeIDs requires managed EPE with mTLS enabled" -}}
{{- end -}}
{{- if $epeTLS -}}
{{- if eq .Values.epe.mode "managed" -}}
{{- $certificateSource := .Values.epe.tls.certificateSource | default dict -}}
{{- if and (hasKey $certificateSource "ca") (hasKey $certificateSource "file") -}}
{{- fail "epe.tls.certificateSource.ca and file are mutually exclusive" -}}
{{- end -}}
{{- range $kind, $settings := $certificateSource -}}
{{- if not (has $kind (list "ca" "file")) -}}
{{- fail "epe.tls.certificateSource must select ca or file" -}}
{{- end -}}
{{- if eq $kind "ca" -}}
{{- range $field, $value := $settings -}}
{{- if empty $value -}}
{{- fail (printf "epe.tls.certificateSource.ca.%s must not be empty when specified" $field) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if eq $kind "file" -}}
{{- range $field := list "certificateFile" "privateKeyFile" "caCertificateFile" -}}
{{- if empty (index $settings $field) -}}
{{- fail (printf "epe.tls.certificateSource.file.%s is required" $field) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if and (eq .Values.epe.mode "external") (empty .Values.epe.tls.peerSpiffeIDs) -}}
{{- fail "epe.tls.peerSpiffeIDs is required for external mTLS" -}}
{{- end -}}
{{- end -}}
{{- if eq .Values.epe.mode "managed" -}}
{{- if le (int .Values.epe.terminationGracePeriodSeconds) (int .Values.epe.preStopDelaySeconds) -}}
{{- fail "epe.terminationGracePeriodSeconds must exceed epe.preStopDelaySeconds to leave time for RPC draining" -}}
{{- end -}}
{{- if not (has .Values.epe.secretWatchScope (list "system" "cluster")) -}}
{{- fail "epe.secretWatchScope must be system or cluster" -}}
{{- end -}}
{{- $source := .Values.epe.credentialProvider.mtls.source -}}
{{- if not (has $source (list "secret" "none")) -}}
{{- fail (printf "epe.credentialProvider.mtls.source must be secret or none; got %q" $source) -}}
{{- end -}}
{{- if and (eq $source "secret") (or (empty .Values.epe.credentialProvider.mtls.secret.namespace) (empty .Values.epe.credentialProvider.mtls.secret.name)) -}}
{{- fail "epe.credentialProvider.mtls.secret.namespace and name are required when source=secret" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "admin.selectorLabels" -}}
app.kubernetes.io/name: agentio-admin
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "agentio.adminPasswordSecretName" -}}
{{- default (printf "%s-admin-password" .Release.Name) .Values.admin.passwordSecret -}}
{{- end -}}

{{- define "agentiod.name" -}}
{{- default "agentiod" .Values.agentiod.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "agentiod.fullname" -}}
{{- default (include "agentiod.name" .) .Values.agentiod.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "agentiod.labels" -}}
helm.sh/chart: {{ include "agentio.chart" . }}
app.kubernetes.io/name: {{ include "agentiod.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: agentio
app.kubernetes.io/component: control-plane
{{- end -}}

{{- define "agentiod.selectorLabels" -}}
app.kubernetes.io/name: {{ include "agentiod.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "agentiod.policyFullname" -}}
{{- printf "%s-policy" (include "agentiod.fullname" . | trunc 56 | trimSuffix "-") -}}
{{- end -}}

{{- define "agentiod.policyAddress" -}}
{{- $service := include "agentiod.fullname" . -}}
{{- if .Values.agentiod.policyPool.enabled -}}
{{- $service = include "agentiod.policyFullname" . -}}
{{- end -}}
{{- printf "%s.%s.svc.%s:15012" $service .Release.Namespace .Values.global.clusterDomain -}}
{{- end -}}

{{- define "agentiod.serviceAccountName" -}}
{{- default (include "agentiod.fullname" .) .Values.agentiod.serviceAccount.name -}}
{{- end -}}

{{- define "agentiod.image" -}}
{{- if .Values.agentiod.image.digest -}}
{{- printf "%s@%s" (required "agentiod.image.repository is required when digest is set" .Values.agentiod.image.repository) .Values.agentiod.image.digest -}}
{{- else if .Values.agentiod.image.repository -}}
{{- printf "%s:%s" .Values.agentiod.image.repository (.Values.agentiod.image.tag | default .Values.global.tag) -}}
{{- else -}}
{{- printf "%s/%s:%s" .Values.global.hub .Values.agentiod.image.name (.Values.agentiod.image.tag | default .Values.global.tag) -}}
{{- end -}}
{{- end -}}

{{- define "agentiod.componentImage" -}}
{{- $image := index . 0 -}}
{{- $name := index . 1 -}}
{{- $root := index . 2 -}}
{{- if $image -}}{{ $image }}{{- else -}}{{ printf "%s/%s:%s" $root.Values.global.hub $name $root.Values.global.tag }}{{- end -}}
{{- end -}}

{{- define "agentiod.webhookName" -}}
{{- default (printf "%s-sidecar-injector-%s" (include "agentiod.fullname" .) .Release.Namespace) .Values.agentiod.injector.webhookName -}}
{{- end -}}

{{- define "agentiod.caConfigMapName" -}}
{{- default .Values.global.caCertConfigMap .Values.agentiod.ca.configMapName -}}
{{- end -}}

{{- define "agentiod.caAddress" -}}
{{- printf "%s.%s.svc.%s:15012" (include "agentiod.fullname" .) .Release.Namespace .Values.global.clusterDomain -}}
{{- end -}}

{{- define "agentio-cni.name" -}}{{ default "agentio-cni" .Values.cni.nameOverride | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- define "agentio-cni.fullname" -}}{{ default (include "agentio-cni.name" .) .Values.cni.fullnameOverride | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- define "agentio-cni.serviceAccountName" -}}{{ default (include "agentio-cni.fullname" .) .Values.cni.serviceAccount.name }}{{- end -}}
{{- define "agentio-cni.image" -}}
{{- if .Values.cni.image.digest }}{{ printf "%s@%s" (required "cni.image.repository is required when digest is set" .Values.cni.image.repository) .Values.cni.image.digest }}{{ else if .Values.cni.image.repository }}{{ printf "%s:%s" .Values.cni.image.repository (.Values.cni.image.tag | default .Values.global.tag) }}{{ else }}{{ printf "%s/%s:%s" .Values.global.hub .Values.cni.image.name (.Values.cni.image.tag | default .Values.global.tag) }}{{ end }}
{{- end -}}
{{- define "agentio-cni.labels" -}}
helm.sh/chart: {{ include "agentio.chart" . }}
app.kubernetes.io/name: {{ include "agentio-cni.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: agentio
app.kubernetes.io/component: cni
{{- end -}}
{{- define "agentio-cni.selectorLabels" -}}
app.kubernetes.io/name: {{ include "agentio-cni.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "ztunnel.name" -}}{{ default "ztunnel" .Values.ztunnel.nameOverride | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- define "ztunnel.fullname" -}}{{ default (include "ztunnel.name" .) .Values.ztunnel.fullnameOverride | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- define "ztunnel.serviceAccountName" -}}{{ default (include "ztunnel.fullname" .) .Values.ztunnel.serviceAccount.name }}{{- end -}}
{{- define "ztunnel.image" -}}
{{- if .Values.ztunnel.image.digest }}{{ printf "%s@%s" (required "ztunnel.image.repository is required when digest is set" .Values.ztunnel.image.repository) .Values.ztunnel.image.digest }}{{ else if .Values.ztunnel.image.repository }}{{ printf "%s:%s" .Values.ztunnel.image.repository (.Values.ztunnel.image.tag | default .Values.global.tag) }}{{ else }}{{ printf "%s/%s:%s" .Values.global.hub .Values.ztunnel.image.name (.Values.ztunnel.image.tag | default .Values.global.tag) }}{{ end }}
{{- end -}}
{{- define "ztunnel.xdsAddress" -}}{{ printf "%s.%s.svc.%s:15012" (include "agentiod.fullname" .) .Release.Namespace .Values.global.clusterDomain }}{{- end -}}
{{- define "ztunnel.labels" -}}
helm.sh/chart: {{ include "agentio.chart" . }}
app.kubernetes.io/name: {{ include "ztunnel.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: agentio
app.kubernetes.io/component: ztunnel
{{- end -}}
{{- define "ztunnel.selectorLabels" -}}
app.kubernetes.io/name: {{ include "ztunnel.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "gateway.name" -}}{{ default "agentio-egress" .Values.egressGateway.nameOverride | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- define "gateway.fullname" -}}{{ default (include "gateway.name" .) .Values.egressGateway.fullnameOverride | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- define "gateway.serviceAccountName" -}}{{ default (include "gateway.fullname" .) .Values.egressGateway.serviceAccount.name }}{{- end -}}
{{- define "gateway.image" -}}
{{- if .Values.egressGateway.image.digest }}{{ printf "%s@%s" (required "egressGateway.image.repository is required when digest is set" .Values.egressGateway.image.repository) .Values.egressGateway.image.digest }}{{ else if .Values.egressGateway.image.repository }}{{ printf "%s:%s" .Values.egressGateway.image.repository (.Values.egressGateway.image.tag | default .Values.global.tag) }}{{ else }}{{ printf "%s/%s:%s" .Values.global.hub .Values.egressGateway.image.name (.Values.egressGateway.image.tag | default .Values.global.tag) }}{{ end }}
{{- end -}}
{{- define "gateway.xdsAddress" -}}{{ include "agentiod.policyAddress" . }}{{- end -}}
{{- define "gateway.epeAddress" -}}{{ include "agentio.epeAddress" . }}{{- end -}}
{{- define "gateway.labels" -}}
helm.sh/chart: {{ include "agentio.chart" . }}
app.kubernetes.io/name: {{ include "gateway.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: agentio
app.kubernetes.io/component: egress-gateway
gateway.networking.k8s.io/gateway-name: {{ include "gateway.fullname" . }}
{{- end -}}
{{- define "gateway.selectorLabels" -}}
gateway.networking.k8s.io/gateway-name: {{ include "gateway.fullname" . }}
{{- end -}}

{{- define "epe.name" -}}{{ default "agentio-epe" .Values.epe.nameOverride | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- define "epe.fullname" -}}{{ default (include "epe.name" .) .Values.epe.fullnameOverride | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- define "epe.serviceAccountName" -}}{{ default (include "epe.fullname" .) .Values.epe.serviceAccount.name }}{{- end -}}
{{- define "epe.image" -}}
{{- if .Values.epe.image.digest }}{{ printf "%s@%s" (required "epe.image.repository is required when digest is set" .Values.epe.image.repository) .Values.epe.image.digest }}{{ else if .Values.epe.image.repository }}{{ printf "%s:%s" .Values.epe.image.repository (.Values.epe.image.tag | default .Values.global.tag) }}{{ else }}{{ printf "%s/%s:%s" .Values.global.hub .Values.epe.image.name (.Values.epe.image.tag | default .Values.global.tag) }}{{ end }}
{{- end -}}
{{- define "epe.labels" -}}
helm.sh/chart: {{ include "agentio.chart" . }}
app.kubernetes.io/name: {{ include "epe.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: agentio
app.kubernetes.io/component: extproc
{{- end -}}
{{- define "epe.selectorLabels" -}}
app.kubernetes.io/name: {{ include "epe.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "gateway.porterImage" -}}
{{- if .Values.egressGateway.porter.image.digest }}{{ printf "%s@%s" (required "porter image repository is required when digest is set" .Values.egressGateway.porter.image.repository) .Values.egressGateway.porter.image.digest }}{{ else if .Values.egressGateway.porter.image.repository }}{{ printf "%s:%s" .Values.egressGateway.porter.image.repository (.Values.egressGateway.porter.image.tag | default .Values.global.tag) }}{{ else }}{{ printf "%s/%s:%s" .Values.global.hub .Values.egressGateway.porter.image.name (.Values.egressGateway.porter.image.tag | default .Values.global.tag) }}{{ end }}
{{- end -}}
