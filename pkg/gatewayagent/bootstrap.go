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

package gatewayagent

import (
	"bytes"
	"cmp"
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"

	"text/template"

	_ "github.com/cncf/xds/go/udpa/type/v1"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/bootstrap/dynamic_modules/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/bootstrap/internal_listener/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/config/validators/dynamic_modules/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	_ "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	"google.golang.org/protobuf/encoding/protojson"
)

// shortcut: Envoy 1.40 internal-socket RST drops TLS CONNECT response bytes;
// restore its default once the internal CONNECT close regression passes with RST enabled.
//
//go:embed envoy_bootstrap.json.tmpl
var bootstrapTemplate string

func bootstrapConfig(c Config) (*bootstrapv3.Bootstrap, error) {
	localhost, wildcard := localAddresses(c.IP)
	metadata := maps.Clone(c.Metadata)
	if metadata == nil {
		metadata = map[string]any{}
	}
	for key, value := range map[string]string{"POD_NAME": c.PodName,
		"POD_NAMESPACE":    c.Namespace,
		"INSTANCE_IP":      c.IP,
		"POD_UID":          c.PodUID,
		"NODE_NAME":        c.NodeName,
		"CLUSTER_ID":       c.ClusterID,
		"AGENTIO_VERSION":  BuildInfo().Version,
		"AGENTIO_REVISION": BuildInfo().Revision} {
		metadata[key] = value
	}
	parameters := map[string]any{
		"NodeID":             c.nodeID(),
		"LogAsJSON":          c.LogAsJSON,
		"ServiceCluster":     cmp.Or(serviceClusterEnv.Get(), serviceClusterEnv.DefaultValue),
		"Metadata":           metadata,
		"Localhost":          localhost,
		"Wildcard":           wildcard,
		"SDSSocket":          c.SDSSocket,
		"XDSSocket":          c.XDSSocket,
		"StatsFlushInterval": fmt.Sprintf("%.9fs", c.StatsFlushInterval.Seconds()),
	}
	t, err := template.New("gateway").Funcs(template.FuncMap{"json": func(v any) (string, error) {
		b, err := json.Marshal(v)
		return string(b), err
	}}).Parse(bootstrapTemplate)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := t.Execute(&b, parameters); err != nil {
		return nil, err
	}
	content, err := customizeBootstrap(b.Bytes(), c)
	if err != nil {
		return nil, err
	}
	result := &bootstrapv3.Bootstrap{}
	if err := protojson.Unmarshal(content, result); err != nil {
		return nil, err
	}
	return result, result.ValidateAll()
}
