// Copyright 2026 The Kruise Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	yamlv3 "go.yaml.in/yaml/v3"
)

// Apply also imports already published bundles. Keep these adaptations out of
// the standalone chart and use the bundle's values to identify its API.
func finishChartSync(target, helperDir, tag string, agentio *yamlv3.Node) error {
	path := filepath.Join(helperDir, "_agentio-registry.tpl")
	if err := os.WriteFile(path, []byte(warning+registryImageHelper), 0o644); err != nil {
		return err
	}
	gateway := yamlMappingValue(agentio, "egressGateway")
	modern := gateway != nil && yamlMappingValue(gateway, "enabled") != nil
	if modern {
		if err := adaptManagerUpgrade(target); err != nil {
			return err
		}
	}
	return updateIntegrationDocs(target, tag, gateway, modern)
}

func adaptManagerUpgrade(target string) error {
	root := filepath.Join(target, "templates", "agentio")
	helpers := filepath.Join(root, "_helpers.tpl")
	content, err := os.ReadFile(helpers)
	if err != nil {
		return err
	}
	const selector = `{{- define "agentio.gateway.selectorLabels" -}}`
	const label = `networking.agents.kruise.io/sandbox-egress: "true"`
	text := string(content)
	_, body, found := strings.Cut(text, selector)
	if !found {
		return fmt.Errorf("missing gateway selector helper in %s", helpers)
	}
	body, _, _ = strings.Cut(body, "{{- end")
	if !strings.Contains(body, label) {
		text = strings.Replace(text, selector, selector+"\n"+label, 1)
	}
	const source = "$source := .Values.agentio.epe.credentialProvider.mtls.source"
	secretOnly := strings.Contains(text, `(list "secret" "none")`)
	if secretOnly {
		text += providerMTLS
	}
	if err := os.WriteFile(helpers, []byte(text+gatewayEnabled), 0o644); err != nil {
		return err
	}
	// Resolve old values wherever used, independently of Helm template order.
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		s := strings.ReplaceAll(
			string(data),
			".Values.agentio.egressGateway.enabled",
			`(eq (include "agentio.staticGateway" .) "true")`,
		)
		if secretOnly && strings.Contains(s, source) {
			s = strings.NewReplacer(
				source, `$mtls := include "agentio.providerMTLS" . | fromJson }}{{- $source := $mtls.source`,
				".Values.agentio.epe.credentialProvider.mtls.secret.", "$mtls.secret.",
			).Replace(s)
		}
		if s == string(data) {
			return nil
		}
		return os.WriteFile(path, []byte(s), 0o644)
	})
	if err != nil || !secretOnly {
		return err
	}
	return adaptProviderCertificate(target)
}

const gatewayEnabled = `
{{- define "agentio.staticGateway" -}}
{{- $gateway := .Values.agentio.egressGateway -}}
{{- if hasKey $gateway "mode" -}}
  {{- if not (has $gateway.mode (list "disabled" "static")) -}}
    {{- fail "unsupported agentio.egressGateway.mode: migrate Gateway API resources separately and set agentio.egressGateway.enabled explicitly" -}}
  {{- end -}}
  {{- eq $gateway.mode "static" -}}
{{- else -}}
  {{- $gateway.enabled -}}
{{- end -}}
{{- end -}}
`

const providerMTLS = `
{{- define "agentio.providerMTLS" -}}
{{- $mtls := deepCopy .Values.agentio.epe.credentialProvider.mtls -}}
{{- if eq $mtls.source "files" -}}
  {{- $name := default (printf "%s-mtls-client-cert" (include "agentio.epe.fullname" .)) $mtls.secretName -}}
  {{- $_ := set $mtls "source" "secret" -}}
  {{- $_ := set $mtls "secret" (dict "namespace" (include "agentio.namespace" .) "name" $name) -}}
{{- end -}}
{{- toJson $mtls -}}
{{- end -}}
`

func adaptProviderCertificate(target string) error {
	path := filepath.Join(target, "templates", "tls", "epe-certificate.yaml")
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	s := string(data)
	start := strings.Index(s, `{{- if ne .Values.agentio.epe.credentialProvider.mtls.source "files" }}`)
	end := strings.Index(s, "apiVersion: cert-manager.io/v1")
	if start < 0 {
		return nil
	}
	if end < start || !strings.Contains(s, `{{ include "agentio.epe.mtlsSecretName" . }}`) {
		return fmt.Errorf("unrecognized EPE certificate template in %s", path)
	}
	s = s[:start] + `{{- $mtls := include "agentio.providerMTLS" . | fromJson }}
{{- if or (ne $mtls.source "secret") (ne $mtls.secret.namespace (include "agentio.namespace" .)) }}
{{- fail "tls.epe.enabled requires a credential provider Secret in the Agentio namespace" }}
{{- end }}
{{- $tls := .Values.tls.epe }}
{{- $epeName := include "agentio.epe.fullname" . }}
` + s[end:]
	s = strings.Replace(s, `{{ include "agentio.epe.mtlsSecretName" . }}`, `{{ $mtls.secret.name | quote }}`, 1)
	if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
		return err
	}
	values := filepath.Join(target, "values.yaml")
	data, err = os.ReadFile(values)
	if err != nil {
		return err
	}
	s = strings.Replace(string(data), `    # agentio.epe.credentialProvider.mtls.source=files. The certificate is
    # written into the same files Secret EPE mounts, with keys remapped to the
    # client.crt/client.key/ca.crt names EPE reads.`, `    # agentio.epe.credentialProvider.mtls.source=secret. Set secret.name and
    # secret.namespace to the Secret EPE watches in the Agentio namespace.`, 1)
	return os.WriteFile(values, []byte(s), 0o644)
}

func updateIntegrationDocs(target, tag string, gateway *yamlv3.Node, modern bool) error {
	path := filepath.Join(target, "README.md")
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	renames := strings.NewReplacer(
		"agentio.egressGateway.mode=disabled", "agentio.egressGateway.enabled=false",
		"agentio.epe.credentialProvider.mtls.source=files", "agentio.epe.credentialProvider.mtls.source=secret",
	)
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		switch {
		case strings.HasPrefix(line, "| `agentio.") && strings.Contains(line, ".tag` |"):
			columns := strings.Split(line, " | ")
			columns[len(columns)-1] = "`" + tag + "` |"
			lines[i] = strings.Join(columns, " | ")
		case strings.HasPrefix(line, "Agentio images use the fixed `"):
			lines[i] = "Agentio images use the fixed `" + tag + "` tag by default. An optional `digest` overrides the tag."
		case !modern:
			continue
		case strings.HasPrefix(line, "| `agentio.egressGateway.mode`"):
			lines[i] = "| `agentio.egressGateway.enabled` | Deploy the static gateway. Legacy `mode=disabled` or `mode=static` takes precedence. Migrate Gateway API objects separately. | `true` |"
		case strings.HasPrefix(line, "| `agentio.egressGateway.image.repository`"):
			repo := yamlMappingValue(yamlMappingValue(gateway, "image"), "repository")
			lines[i] = "| `agentio.egressGateway.image.repository` | Egress gateway proxy image repository | `" + repo.Value + "` |"
		case strings.HasPrefix(line, "- **`tls.epe.enabled=true`**"):
			lines[i] = "- **`tls.epe.enabled=true`** issues the managed EPE credential-provider client certificate. Set `agentio.epe.credentialProvider.mtls.source=secret` and supply `mtls.secret.name` and `mtls.secret.namespace` in the Agentio namespace. Legacy `source=files` uses the previous Secret name."
		default:
			lines[i] = renames.Replace(line)
		}
	}
	return os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o644)
}
