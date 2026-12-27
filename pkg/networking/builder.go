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

package networking

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/openkruise/agentio/pkg/util/protoutil"

	configv1 "github.com/openkruise/agentio/api/config/v1"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/openkruise/agentio/pkg/features"
	"github.com/openkruise/agentio/pkg/model"
	envoyfilterpatch "github.com/openkruise/agentio/pkg/networking/envoyfilter"
	"github.com/openkruise/agentio/pkg/networking/telemetry"
)

// Gateway resource names identify the listeners, routes and clusters emitted below.
const (
	ConnectTerminate     = "connect_terminate"
	MainInternal         = "main_internal"
	MainForward          = "main_forward"
	TCPPassthrough       = "tcp_passthrough"
	PassthroughCluster   = "PassthroughCluster"
	HTTPForwardProxy     = "http_forward_proxy"
	TLSConnectOriginate  = "tls_connect_originate"
	WSSOriginate         = "tls_websocket_originate"
	TLSProxyOriginate    = "tls_proxy_originate"
	TLSEndpointOriginate = "tls_endpoint_originate"
	TLSPassthrough       = "tls_passthrough"
	ExtProcCluster       = "sandbox-ext-proc"
	PorterCluster        = "agentio-porter"
	DNSCacheName         = "agentio_dns_cache"
	UpstreamProxyHTTP    = "agentio.proxy.http"
	UpstreamProxyHTTPS   = "agentio.proxy.https"
)

type Inputs struct {
	// ProxyTrustBundle contains the CA PEM used for SecurityProfile HTTPS proxy connections.
	ProxyTrustBundle           string
	Gateway                    model.Gateway
	GlobalExtProc              *configv1.ExtProcProvider
	AdditionalExtProcs         []*configv1.ExtProcProvider
	ExtProcTLSSecrets          map[string]ExtProcTLSSecrets
	EgressAuthorization        *configv1.EgressAuthorization
	BodyProcessing             *structpb.Struct
	Services                   []model.Service
	Endpoints                  []model.Endpoint
	GatewayPatches             []model.GatewayPatch
	TelemetryRootNamespace     string
	TelemetryClusterID         string
	Telemetry                  []model.Telemetry
	TelemetryProviderOverrides *model.TelemetryProviderOverrides
	TrustDomain                string
	// UpstreamTrustBundle contains validated public and additional upstream CA PEM.
	// Direct builders without a bundle use the gateway-local CA file.
	UpstreamTrustBundle string
}

// ExtProcTLSSecrets names the resolved ADS secrets for a processor cluster.
// A cluster with Kubernetes certificate references but no entry has no upstream endpoints.
type ExtProcTLSSecrets struct {
	Certificate       string
	ValidationContext string
	Token             string
}

type effectiveConfig struct {
	gateway               *configv1.EgressGateway
	gatewayIdentity       string
	extProc               *configv1.ExtProcProvider
	additionalExtProcs    []*configv1.ExtProcProvider
	bodyProcessingEnabled bool
	telemetry             *telemetry.Output
}

func (c effectiveConfig) canInspectRequestBody() bool {
	if c.extProc == nil {
		return false
	}
	if c.extProc.GetRequest().GetHeaderMode() != configv1.HeaderSendMode_SKIP {
		return true
	}
	return slices.ContainsFunc(c.additionalExtProcs, func(p *configv1.ExtProcProvider) bool {
		return p.GetRequest().GetHeaderMode() != configv1.HeaderSendMode_SKIP
	})
}

// GatewayCompilation retains static resources and accepted Service bindings for independent EDS updates.
type GatewayCompilation struct {
	StaticResources  []model.Resource
	EndpointBindings []EndpointBinding
}

func Build(inputs Inputs) ([]model.Resource, error) {
	built, err := BuildGateway(inputs)
	if err != nil {
		return nil, err
	}
	resources := built.StaticResources
	for _, binding := range built.EndpointBindings {
		resource, err := binding.BuildResource(inputs.Services, inputs.Endpoints)
		if err != nil {
			return nil, err
		}
		resources = append(resources, resource)
	}
	return resources, nil
}

// BuildGateway compiles static resources and Service bindings without resolving live endpoints.
//
//nolint:gocyclo,funlen // Keep gateway assembly and accepted EDS bindings together.
func BuildGateway(inputs Inputs) (*GatewayCompilation, error) {
	if err := inputs.EgressAuthorization.Validate(); err != nil {
		return nil, err
	}
	if err := inputs.Gateway.ValidateForUse(); err != nil {
		return nil, err
	}
	if inputs.TrustDomain == "" {
		return nil, fmt.Errorf("trust domain is required")
	}
	if features.GatewayConnectTimeout <= 0 {
		return nil, fmt.Errorf("gateway connect timeout must be positive")
	}
	if inputs.UpstreamTrustBundle == "" {
		rootCA := features.ResolveGatewayRootCAPath()
		if strings.TrimSpace(rootCA) == "" {
			return nil, fmt.Errorf("gateway root CA path is required (no OS CA bundle found)")
		}
		if !filepath.IsAbs(rootCA) {
			return nil, fmt.Errorf("gateway root CA path must be absolute")
		}
	}
	effective, err := resolveConfig(inputs.Gateway, inputs.GlobalExtProc)
	if err != nil {
		return nil, err
	}
	effective.bodyProcessingEnabled = inputs.BodyProcessing != nil
	if err := model.ValidateAdditionalExtProcs(inputs.AdditionalExtProcs); err != nil {
		return nil, err
	}
	if effective.extProc != nil {
		effective.additionalExtProcs = inputs.AdditionalExtProcs
	}
	if inputs.TelemetryRootNamespace != "" || inputs.Telemetry != nil || inputs.TelemetryProviderOverrides != nil ||
		inputs.Gateway.Config.GetAccessLogFormat() != nil {
		effective.telemetry, err = telemetry.Build(telemetry.Inputs{
			Gateway:           inputs.Gateway,
			RootNamespace:     inputs.TelemetryRootNamespace,
			ClusterID:         inputs.TelemetryClusterID,
			Telemetry:         inputs.Telemetry,
			ProviderOverrides: inputs.TelemetryProviderOverrides,
		})
		if err != nil {
			return nil, fmt.Errorf("build Gateway Telemetry: %w", err)
		}
	}
	b := &resourceBuilder{
		proxyTrustBundle:    inputs.ProxyTrustBundle,
		upstreamTrustBundle: inputs.UpstreamTrustBundle,
		egressAuthorization: inputs.EgressAuthorization,
		dnsCacheSettings:    inputs.Gateway.Config.GetDnsCache(),
		extProcTLSSecrets:   inputs.ExtProcTLSSecrets,
	}
	clusters, err := b.clusters(effective)
	if err != nil {
		return nil, err
	}
	routes, err := b.routes(effective.gateway)
	if err != nil {
		return nil, err
	}
	listeners, err := b.listeners(effective, inputs.TrustDomain)
	if err != nil {
		return nil, err
	}
	extension, err := b.bodyProcessingExtension(inputs.BodyProcessing)
	if err != nil {
		return nil, fmt.Errorf("build body processing extension: %w", err)
	}
	extensionConfigurations := append(b.extensions, extension)
	if len(inputs.GatewayPatches) > 0 {
		patches := envoyfilterpatch.NewPatchSet(inputs.GatewayPatches)
		clusters, err = envoyfilterpatch.ApplyClusters(patches, clusters)
		if err != nil {
			return nil, fmt.Errorf("apply EnvoyFilter cluster patches: %w", err)
		}
		// Existing timeout patches replace the first dynamic module on main_internal.
		// Keep its position during patching so they cannot replace the SNI policy.
		deadlineSlot := &listenerv3.ListenerFilter{Name: "envoy.filters.listener.dynamic_modules"}
		for _, l := range listeners {
			if !features.GatewayNetworkLimits && l.Name == MainInternal {
				l.ListenerFilters = slices.Insert(l.ListenerFilters, 1, deadlineSlot)
			}
		}
		listeners, err = envoyfilterpatch.ApplyListeners(patches, listeners)
		if err != nil {
			return nil, fmt.Errorf("apply EnvoyFilter listener patches: %w", err)
		}
		for _, l := range listeners {
			if !features.GatewayNetworkLimits && l.Name == MainInternal {
				l.ListenerFilters = slices.DeleteFunc(l.ListenerFilters, func(f *listenerv3.ListenerFilter) bool {
					return proto.Equal(f, deadlineSlot)
				})
			}
		}
		routes, err = envoyfilterpatch.ApplyRoutes(patches, routes)
		if err != nil {
			return nil, fmt.Errorf("apply EnvoyFilter route patches: %w", err)
		}
		extensionConfigurations, err = envoyfilterpatch.ApplyExtensionConfigurations(patches, extensionConfigurations)
		if err != nil {
			return nil, fmt.Errorf("apply EnvoyFilter extension patches: %w", err)
		}
		if err := validatePatchedMessages(clusters, listeners, routes, extensionConfigurations); err != nil {
			return nil, err
		}
	}

	// Derive the HTTP/1 retry route after EnvoyFilter patches so both passes
	// have the same route order, actions and per-filter configuration.
	if effective.canInspectRequestBody() {
		for _, route := range routes {
			if route.Name == HTTPForwardProxy || route.Name == TLSConnectOriginate {
				for _, host := range route.VirtualHosts {
					setInspectionBufferLimits(host)
				}
			}
		}
	}

	resources := make([]model.Resource, 0, len(clusters)+len(routes)+len(listeners)+len(extensionConfigurations))
	for _, message := range clusters {
		resource, err := scopedResource(inputs.Gateway, model.ClusterType, message.GetName(), message)
		if err != nil {
			return nil, err
		}
		resources = append(resources, resource)
	}
	resourcePrefix := inputs.Gateway.ResourceName() + "|"
	var bindings []EndpointBinding
	for i, provider := range append([]*configv1.ExtProcProvider{effective.extProc}, effective.additionalExtProcs...) {
		if provider.GetServiceRef() == nil {
			continue
		}
		name := ExtProcCluster
		if i > 0 {
			name = AdditionalExtProcName(provider)
		}
		if model.ExtProcUsesSecrets(provider) {
			if _, ready := inputs.ExtProcTLSSecrets[name]; !ready {
				continue
			}
		}
		port := provider.GetPort()
		if port == 0 {
			port = 9002
		}
		target := ServiceTarget{
			Namespace: provider.GetServiceRef().GetNamespace(),
			Name:      provider.GetServiceRef().GetName(),
			Port:      port,
		}
		bindings = append(bindings, EndpointBinding{
			Key:          model.ResourceKey{TypeURL: model.EndpointType, Name: resourcePrefix + name},
			XDSName:      name,
			GatewayOwner: inputs.Gateway.ResourceName(),
			Target:       target,
		})
	}
	for _, message := range routes {
		resource, err := scopedResource(inputs.Gateway, model.RouteType, message.GetName(), message)
		if err != nil {
			return nil, err
		}
		resources = append(resources, resource)
	}
	for _, message := range listeners {
		resource, err := scopedResource(inputs.Gateway, model.ListenerType, message.GetName(), message)
		if err != nil {
			return nil, err
		}
		resources = append(resources, resource)
	}
	for _, message := range extensionConfigurations {
		resource, err := scopedResource(inputs.Gateway, model.ExtensionConfigurationType, message.GetName(), message)
		if err != nil {
			return nil, err
		}
		resources = append(resources, resource)
	}
	return &GatewayCompilation{StaticResources: resources, EndpointBindings: bindings}, nil
}

func validatePatchedMessages(
	clusters []*clusterv3.Cluster,
	listeners []*listenerv3.Listener,
	routes []*routev3.RouteConfiguration,
	extensions []*corev3.TypedExtensionConfig,
) error {
	if err := validatePatchedGroup(clusters); err != nil {
		return err
	}
	if err := validatePatchedGroup(listeners); err != nil {
		return err
	}
	if err := validatePatchedGroup(routes); err != nil {
		return err
	}
	return validatePatchedGroup(extensions)
}

func validatePatchedGroup[T interface{ ValidateAll() error }](messages []T) error {
	for _, message := range messages {
		if err := message.ValidateAll(); err != nil {
			return fmt.Errorf("EnvoyFilter produced invalid gateway resource: %w", err)
		}
	}
	return nil
}

func resolveConfig(gateway model.Gateway, globalExtProc *configv1.ExtProcProvider) (effectiveConfig, error) {
	result := effectiveConfig{gateway: gateway.Config, gatewayIdentity: gateway.ResourceName()}
	if override := gateway.Config.GetExtProc(); override != nil {
		// Only an absent override inherits the global provider.
		if model.ExtProcEnabled(override) {
			result.extProc = override
		}
	} else if model.ExtProcEnabled(globalExtProc) {
		result.extProc = globalExtProc
	}
	if err := model.ValidateExtProcServiceRef(result.extProc); err != nil {
		return effectiveConfig{}, err
	}
	if err := model.ValidateExtProcSecurity(result.extProc); err != nil {
		return effectiveConfig{}, err
	}
	return result, nil
}

func scopedResource(gateway model.Gateway, typeURL, name string, message proto.Message) (model.Resource, error) {
	value, err := protoutil.MarshalAny(message)
	if err != nil {
		return model.Resource{}, fmt.Errorf("marshal gateway resource %s: %w", name, err)
	}
	return model.Resource{
		Key:     model.ResourceKey{TypeURL: typeURL, Name: gateway.ResourceName() + "|" + name},
		XDSName: name,
		Value:   value,
		Facts:   model.ResourceFacts{GatewayOwner: gateway.ResourceName()},
	}, nil
}

// AdditionalExtProcName is the Envoy filter and cluster name of a named processor.
func AdditionalExtProcName(provider *configv1.ExtProcProvider) string {
	return "agentio.additional-ext-proc." + provider.GetName()
}
