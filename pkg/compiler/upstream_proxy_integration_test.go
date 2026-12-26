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

package compiler

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discoveryservice "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	extservice "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	api "github.com/openkruise/agents-api/agents/v1alpha1"
	"golang.org/x/net/http2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/structpb"

	configv1 "github.com/openkruise/agentio/api/config/v1"
	extensionsv1 "github.com/openkruise/agentio/api/extensions/v1"
	securityv1 "github.com/openkruise/agentio/api/security/v1"
	workloadv1 "github.com/openkruise/agentio/api/workload/v1"
	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/extproc"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/egressauthz"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/headermutation"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/tokentransform"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/tokentransform/signers/aliyun"
	"github.com/openkruise/agentio/extensions/epe/pkg/policy/securityprofile"
	"github.com/openkruise/agentio/extensions/epe/pkg/subject"
	"github.com/openkruise/agentio/extensions/epe/pkg/wiring"
	dnsclient "github.com/openkruise/agentio/pkg/dns"
	"github.com/openkruise/agentio/pkg/features"
	"github.com/openkruise/agentio/pkg/model"
	"github.com/openkruise/agentio/pkg/networking"
	"github.com/openkruise/agentio/pkg/policy"
)

type nativeProfileStore struct{ profile *securityprofile.Profile }

func discardTestErr(error) {}

type nativePostProcessor struct {
	extservice.UnimplementedExternalProcessorServer
	mutateRequest bool
	calls         atomic.Int64
}

func (s *nativePostProcessor) Process(stream extservice.ExternalProcessor_ProcessServer) error {
	for {
		r, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		s.calls.Add(1)
		out := &extservice.ProcessingResponse{}
		if r.GetRequestHeaders() != nil {
			response := &extservice.CommonResponse{}
			if s.mutateRequest {
				response.HeaderMutation = &extservice.HeaderMutation{
					SetHeaders: []*corev3.HeaderValueOption{
						{Header: &corev3.HeaderValue{Key: "x-post-processor", RawValue: []byte("modified")}},
						{Header: &corev3.HeaderValue{Key: "x-agentio-sandbox-token", RawValue: []byte("late-token")}},
					},
				}
			}
			out.Response = &extservice.ProcessingResponse_RequestHeaders{
				RequestHeaders: &extservice.HeadersResponse{Response: response},
			}
		} else if r.GetResponseHeaders() != nil {
			out.Response = &extservice.ProcessingResponse_ResponseHeaders{
				ResponseHeaders: &extservice.HeadersResponse{
					Response: &extservice.CommonResponse{
						HeaderMutation: &extservice.HeaderMutation{
							SetHeaders: []*corev3.HeaderValueOption{
								{Header: &corev3.HeaderValue{Key: "x-post-response", RawValue: []byte("kept")}},
							},
						},
					},
				},
			}
		} else {
			return fmt.Errorf("unexpected additional processor phase")
		}
		if err := stream.Send(out); err != nil {
			return err
		}
	}
}

// Use the production Aliyun signer with fixture credentials inside the engine,
// so the proxy decision and signed query are returned in the same response.
type nativeQuerySigner struct{ filter.Filter }

func (s nativeQuerySigner) OnRequestHeaders(ctx context.Context, st *filter.Stream) (filter.Action, error) {
	action, err := s.Filter.OnRequestHeaders(ctx, st)
	if err != nil {
		return action, err
	}
	mutations, err := aliyun.New().
		Sign(ctx, st, nil, nil, tokentransform.Credential{AccessKeyID: "test-ak", AccessKeySecret: "test-sk", SecurityToken: "test-token"}, nil)
	if err != nil {
		return filter.Action{}, err
	}
	return filter.Continue(append(action.Mutations(), mutations...)...), nil
}

type nativeADS struct {
	discoveryservice.UnimplementedAggregatedDiscoveryServiceServer
	workload *anypb.Any
	profiles map[string]*anypb.Any
	requests atomic.Int64
}

func (s *nativeADS) DeltaAggregatedResources(
	stream discoveryservice.AggregatedDiscoveryService_DeltaAggregatedResourcesServer,
) error {
	md, _ := metadata.FromIncomingContext(stream.Context())
	if values := md.Get("authorization"); len(values) != 1 || values[0] != "Bearer native-fixture" {
		return status.Error(codes.Unauthenticated, "fixture bearer required")
	}
	for {
		request, err := stream.Recv()
		if err != nil {
			return err
		}
		if request.ErrorDetail != nil {
			return fmt.Errorf("Porter rejected ADS: %v", request.ErrorDetail)
		}
		if len(request.ResourceNamesSubscribe) == 0 {
			continue
		}
		response := &discoveryservice.DeltaDiscoveryResponse{
			TypeUrl: request.TypeUrl,
			Nonce:   fmt.Sprint(s.requests.Add(1)),
		}
		for _, name := range request.ResourceNamesSubscribe {
			switch request.TypeUrl {
			case model.WorkloadType:
				resource := &discoveryservice.Resource{
					Name:     "Kubernetes//Pod/ns/pod",
					Version:  "1",
					Resource: s.workload,
				}
				if name != "*" && name != resource.Name {
					resource.Aliases = []string{name}
				}
				response.Resources = append(response.Resources, resource)
			case model.SecurityProfileType:
				for resourceName, resource := range s.profiles {
					if name == "*" || name == resourceName {
						response.Resources = append(response.Resources, &discoveryservice.Resource{
							Name:     resourceName,
							Version:  "1",
							Resource: resource,
						})
					}
				}
			default:
				response.RemovedResources = append(response.RemovedResources, name)
			}
		}
		if err := stream.Send(response); err != nil {
			return err
		}
	}
}

type nativeVerdictServer struct {
	inner extservice.ExternalProcessorServer
	fault string
}
type nativeVerdictStream struct {
	extservice.ExternalProcessor_ProcessServer
	fault string
}

func (s nativeVerdictServer) Process(stream extservice.ExternalProcessor_ProcessServer) error {
	return s.inner.Process(nativeVerdictStream{stream, s.fault})
}
func (s nativeVerdictStream) Send(response *extservice.ProcessingResponse) error {
	metadata := response.GetDynamicMetadata().GetFields()["agentio.proxy"].GetStructValue()
	if metadata != nil {
		switch s.fault {
		case "invalid-scheme":
			metadata.Fields["scheme"] = structpb.NewStringValue("tcp")
		case "empty-pin":
			metadata.Fields["address"] = structpb.NewStringValue("")
		case "missing-proxy-name":
			delete(metadata.Fields, "server_name")
		case "missing-pin":
			delete(metadata.Fields, "address")
		}
	}
	return s.ExternalProcessor_ProcessServer.Send(response)
}

func (s nativeProfileStore) ResolveProfiles(context.Context, subject.Subject) ([]*securityprofile.Profile, error) {
	return []*securityprofile.Profile{s.profile}, nil
}

type nativeCert struct {
	cert  tls.Certificate
	pem   string
	key   string
	roots *x509.CertPool
}

type nativeHBONE struct {
	root   string
	chain  string
	key    string
	client tls.Certificate
	roots  *x509.CertPool
}

func nativeHBONECertificates(t *testing.T) nativeHBONE {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	parent := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hbone.root.test"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, parent, parent, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(root)
	mint := func(client bool) (tls.Certificate, string, string) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: "gateway.test"},
			DNSNames:     []string{"gateway.test"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		if client {
			uri, err := url.Parse("spiffe://cluster.local/ns/ns/sa/default")
			if err != nil {
				t.Fatal(err)
			}
			leaf.SerialNumber = big.NewInt(3)
			leaf.DNSNames = nil
			leaf.URIs = []*url.URL{uri}
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, parent, &key.PublicKey, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		chain, private := pem.EncodeToMemory(
			&pem.Block{Type: "CERTIFICATE", Bytes: der},
		), pem.EncodeToMemory(
			&pem.Block{Type: "PRIVATE KEY", Bytes: raw},
		)
		pair, err := tls.X509KeyPair(chain, private)
		if err != nil {
			t.Fatal(err)
		}
		return pair, string(chain), string(private)
	}
	_, chain, key := mint(false)
	client, _, _ := mint(true)
	return nativeHBONE{root: string(root), chain: chain, key: key, client: client, roots: roots}
}

func nativeCertificate(t *testing.T, name string, ips ...net.IP) nativeCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		DNSNames:              []string{name},
		IPAddresses:           ips,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if name == "localhost" {
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	c, k := pem.EncodeToMemory(
		&pem.Block{Type: "CERTIFICATE", Bytes: der},
	), pem.EncodeToMemory(
		&pem.Block{Type: "PRIVATE KEY", Bytes: raw},
	)
	pair, err := tls.X509KeyPair(c, k)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(c)
	return nativeCert{pair, string(c), string(k), roots}
}

// Compiler protobufs travel over TLS/Bearer Delta ADS to the real Porter
// client and ext_proc processor, then through the production EPE resolver,
// Rust module, and generated Envoy graph. HBONE uses a real mTLS client URI
// SAN; fixture ADS supplies workload lookup data and compiled profile bodies.
func TestUpstreamProxyIntegration(t *testing.T) {
	binary, projector := os.Getenv("AGENTIO_TEST_ENVOY_BINARY"), os.Getenv("AGENTIO_TEST_PORTER_PROJECTOR")
	if binary == "" || projector == "" {
		t.Skip("requires rebuilt Linux module, pinned Envoy, and Porter native_projection example")
	}
	old := features.EnableSNITrafficPolicy
	features.EnableSNITrafficPolicy = true
	defer func() { features.EnableSNITrafficPolicy = old }()
	var proxyIP string
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range addresses {
		p, err := netip.ParsePrefix(value.String())
		if err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() {
			proxyIP = p.Addr().String()
			break
		}
	}
	if proxyIP == "" {
		t.Fatal("non-loopback proxy socket required for mandatory ACL")
	}
	for _, c := range []struct {
		name        string
		originTLS   bool
		proxyTLS    bool
		passthrough bool
		fault       string
	}{
		{"http_http", false, false, false, ""}, {"http_https", false, true, false, ""},
		{"http_hostname_connect", false, false, false, ""},
		{"http_hostname_disabled", false, false, false, ""},
		{"only_proxy_https", false, true, false, ""},
		{"only_proxy_origin_https_via_http", true, false, false, ""}, {"only_proxy_origin_https_via_https", true, true, false, ""},
		{"sequence_http_http", false, false, false, ""}, {"sequence_http_https", false, true, false, ""},
		{"sequence_https_http", true, false, false, ""}, {"sequence_https_https", true, true, false, ""},
		{"sequence_h2_https", true, true, false, ""},
		{"sequence_http_proxy_identity", false, true, false, ""}, {"sequence_https_proxy_identity", true, true, false, ""},
		{"concurrent_https_proxies", true, true, false, ""},
		{"https_http", true, false, false, ""}, {"https_https", true, true, false, ""},
		{"https_h2_http", true, false, false, ""},
		{"signed_query_http", false, false, false, ""}, {"signed_query_https", true, true, false, ""},
		{"absolute_http", false, false, false, ""}, {"absolute_https", true, true, false, ""},

		{"passthrough_http", true, false, true, ""}, {"passthrough_https", true, true, true, ""},
		{"wrong_proxy_ca", true, true, false, "proxy-ca"}, {"wrong_origin_ca", true, true, false, "origin-ca"},
		{"wrong_proxy_san", true, true, false, "proxy-san"}, {"wrong_origin_san", true, true, false, "origin-san"},

		{"passthrough_wrong_proxy_san", true, true, true, "sni-proxy-san"},
		{"passthrough_origin_denied", true, true, true, "sni-origin-deny"},
		{"passthrough_proxy_ip_denied", true, false, true, "sni-proxy-deny"},
		{"passthrough_proxy_ip_as_origin_denied", true, false, true, ""},
		{"passthrough_dns_failure", true, true, true, "sni-dns"}, {"passthrough_proxy_ca_failure", true, true, true, "sni-proxy-ca"},
		{"connect_502", true, true, false, "502"},

		// Same-rule actions use filter order. Separate rules use policy order.
		{"mcp_body_deny", false, false, false, "mcp"},
		{"mcp_body_allow_post_observer", true, true, false, ""},
		{"header_proxy_bypass", false, false, false, ""},
		{"mcp_deny_before_proxy", false, false, false, "mcp"},
		{"mcp_allow_before_proxy", true, true, false, ""},
		{"proxy_before_mcp_deny", false, false, false, ""},
		{"later_block", false, false, false, ""},
		{"block_before_proxy", false, false, false, "block"},
		{"proxy_before_proxy", false, false, false, ""},
		{"bypass_before_proxy", false, false, false, ""},
		{"proxy_before_bypass", false, false, false, ""},
		{"header_before_proxy", false, false, false, ""},
		{"proxy_before_header", false, false, false, ""},

		{"ordinary_http", false, false, false, ""}, {"ordinary_https", true, true, false, ""},
		{"ordinary_http_no_primary_trailers", false, false, false, ""},
		{"ordinary_https_no_primary_trailers", true, true, false, ""},
		{"ordinary_http_postprocessor", false, false, false, ""},
		{"ordinary_http_no_proxy_ca", false, false, false, ""}, {"ordinary_https_no_proxy_ca", true, true, false, ""},
		{"ordinary_http_header_skip", false, false, false, ""},

		{"only_proxy_http_no_ca", false, false, false, ""},
		{"proxy_response_only_processor", true, true, false, ""},
		{"invalid_proxy_scheme", false, false, false, "invalid-scheme"},
		{"missing_pin", false, false, false, "missing-pin"},
		{"empty_endpoint", false, false, false, "empty-pin"},
		{"missing_https_proxy_identity", true, true, false, "missing-proxy-name"},
		{"proxy_ip_acl", false, false, false, "acl"},
		{"unmanaged_connect_native", false, false, false, ""},
		{"managed_connect_denied", false, false, false, ""},
		{"proxy_dns_failure", false, false, false, "dns"},
		{"sse", true, true, false, ""}, {"large_response", true, true, false, ""},
		{"large_upload", true, true, false, ""}, {"upload_trailers", true, true, false, ""},
		{"cancel", true, true, false, ""}, {"truncated", true, true, false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			applicationConnect := strings.HasPrefix(c.name, "unmanaged_connect_")
			ordinary := strings.HasPrefix(c.name, "ordinary_")
			direct := ordinary || c.name == "bypass_before_proxy"
			mcpBodyAllow := c.name == "mcp_body_allow_post_observer"
			waitForMCP := mcpBodyAllow || c.name == "mcp_allow_before_proxy"
			competingProxies := c.name == "proxy_before_proxy"
			concurrentProxies := c.name == "concurrent_https_proxies"
			sameProxyAddress := c.name == "sequence_http_proxy_identity" || c.name == "sequence_https_proxy_identity"
			withTrailers := strings.HasSuffix(c.name, "_trailers")
			var wantOriginProtocol string
			switch c.name {
			case "https_http", "https_https":
				wantOriginProtocol = "HTTP/1.1"
			case "https_h2_http", "sequence_h2_https":
				wantOriginProtocol = "HTTP/2.0"
			}
			originCA, proxyCA, gatewayCA := nativeCertificate(
				t,
				"origin.test",
			), nativeCertificate(
				t,
				"proxy.test",
				net.ParseIP(proxyIP),
			), nativeCertificate(
				t,
				"origin.test",
			)
			if c.fault == "proxy-san" || c.fault == "sni-proxy-san" {
				proxyCA = nativeCertificate(t, "wrong.proxy.test")
			}
			if c.fault == "origin-san" {
				originCA = nativeCertificate(t, "wrong.origin.test")
			}
			var originCalls, proxyConnections, connects atomic.Int64
			release, canceled := make(chan struct{}), make(chan struct{})
			origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				originCalls.Add(1)
				if wantOriginProtocol != "" && r.Proto != wantOriginProtocol {
					t.Errorf("origin protocol = %s, want %s", r.Proto, wantOriginProtocol)
				}
				if c.name == "https_http" && r.Host != "origin.test" {
					t.Errorf("tunneled Host = %q, want origin.test", r.Host)
				}
				if strings.HasPrefix(c.name, "signed_query") &&
					(r.URL.Query().Get("AccessKeyId") != "test-ak" || r.URL.Query().Get("Signature") == "old" || r.URL.Query().Get("Signature") == "") {
					t.Errorf("signed query missing: %s", r.URL.RawQuery)
				}
				wantHeader := "payments"
				if c.passthrough || strings.HasPrefix(c.name, "only_proxy") ||
					strings.Contains(c.name, "no_primary") || strings.Contains(c.name, "header_skip") ||
					c.name == "proxy_before_header" || c.name == "bypass_before_proxy" {
					wantHeader = ""
				}
				if got := r.Header.Get("x-egress-route"); got != wantHeader {
					t.Errorf("origin x-egress-route = %q, want %q", got, wantHeader)
				}
				if (mcpBodyAllow || c.name == "ordinary_http_postprocessor") &&
					(r.Header.Get("x-post-processor") != "modified" ||
						r.Header.Get("x-agentio-sandbox-token") != "late-token") {
					t.Error("request lost an additional processor header")
				}
				if !c.passthrough && !direct && r.Header.Get("proxy-authorization") != "" {
					t.Error("client proxy-authorization reached the origin")
				}
				if !c.passthrough && (r.Header.Get("x-agentio-proxy-trace") != "kept" ||
					r.Header.Get("x-agentio-sandbox-id") != "business-id") {
					t.Error("request lost a business header")
				}
				count, err := io.Copy(io.Discard, r.Body)
				if err != nil {
					t.Error(err)
				}
				if c.name == "large_upload" && count != 1<<20 {
					t.Errorf("upload bytes=%d", count)
				}
				if withTrailers && r.Trailer.Get("X-Sent") != "done" {
					t.Errorf("request trailers=%v", r.Trailer)
				}
				if c.name == "cancel" {
					_, writeErr := io.WriteString(w, "origin")
					discardTestErr(writeErr)
					w.(http.Flusher).Flush()
					<-r.Context().Done()
					close(canceled)
					return
				}
				if c.name == "sse" {
					w.Header().Set("Content-Type", "text/event-stream")
					_, writeErr := io.WriteString(w, "data: one\n\n")
					discardTestErr(writeErr)
					w.(http.Flusher).Flush()
					select {
					case <-release:
					case <-r.Context().Done():
						return
					}
					_, writeErr = io.WriteString(w, "data: two\n\n")
					discardTestErr(writeErr)
					return
				}
				if c.name == "truncated" {
					w.Header().Set("Content-Length", "1024")
					_, writeErr := io.WriteString(w, "short")
					discardTestErr(writeErr)
					return
				}
				if strings.HasPrefix(c.name, "sequence") && c.originTLS {
					w.Header().Set("X-Origin-Peer", r.RemoteAddr)
				}
				w.Header().Set("Trailer", "X-End")
				if concurrentProxies && r.URL.Path == "/a" {
					w.(http.Flusher).Flush()
					select {
					case <-release:
					case <-r.Context().Done():
						return
					}
				}
				payload := "origin"
				if c.name == "large_response" {
					payload = strings.Repeat("r", 2<<20)
				}
				_, writeErr := io.WriteString(w, payload)
				discardTestErr(writeErr)
				w.Header().Set("X-End", "done")
			}))
			if direct {
				if err := origin.Listener.Close(); err != nil {
					t.Fatal(err)
				}
				origin.Listener, err = net.Listen("tcp4", "0.0.0.0:0")
				if err != nil {
					t.Fatal(err)
				}
			}
			if c.originTLS {
				origin.TLS = &tls.Config{Certificates: []tls.Certificate{originCA.cert}}
				origin.EnableHTTP2 = wantOriginProtocol == "HTTP/2.0"
				origin.StartTLS()
			} else {
				origin.Start()
			}
			defer origin.Close()
			originAddress := origin.Listener.Addr().String()
			_, originPort, err := net.SplitHostPort(originAddress)
			if err != nil {
				t.Fatal(err)
			}
			originAuthority := "origin.test:" + originPort
			forward := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: originCA.roots, ServerName: "origin.test"},
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", originAddress)
				}}
			defer forward.CloseIdleConnections()
			proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "CONNECT" {
					connects.Add(1)
					if r.Proto != "HTTP/1.1" {
						t.Errorf("proxy CONNECT protocol = %s, want HTTP/1.1", r.Proto)
					}
					if r.Host != originAuthority {
						t.Errorf("CONNECT authority %q", r.Host)
						w.WriteHeader(400)
						return
					}
					if c.fault == "502" {
						w.WriteHeader(502)
						return
					}
					upstream, err := net.Dial("tcp", originAddress)
					if err != nil {
						t.Error(err)
						w.WriteHeader(502)
						return
					}
					client, buf, err := w.(http.Hijacker).Hijack()
					if err != nil {
						discardTestErr(upstream.Close())
						t.Error(err)
						return
					}
					_, writeErr := buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
					discardTestErr(writeErr)
					discardTestErr(buf.Flush())
					var wg sync.WaitGroup
					wg.Go(func() {
						_, copyErr := io.Copy(upstream, buf)
						discardTestErr(copyErr)
						discardTestErr(upstream.Close())
					})
					wg.Go(func() {
						_, copyErr := io.Copy(client, upstream)
						discardTestErr(copyErr)
						discardTestErr(client.Close())
					})
					wg.Wait()
					return
				}
				if !strings.HasPrefix(r.RequestURI, "http://"+originAuthority+"/") {
					t.Errorf("not absolute-form: %q", r.RequestURI)
					w.WriteHeader(400)
					return
				}
				out := r.Clone(r.Context())
				out.RequestURI = ""
				resp, err := forward.RoundTrip(out)
				if err != nil {
					t.Error(err)
					w.WriteHeader(502)
					return
				}
				defer func() { discardTestErr(resp.Body.Close()) }()
				maps.Copy(w.Header(), resp.Header)
				w.WriteHeader(resp.StatusCode)
				_, copyErr := io.Copy(w, resp.Body)
				discardTestErr(copyErr)
			}))
			if err := proxy.Listener.Close(); err != nil {
				t.Fatal(err)
			}
			proxy.Listener, err = net.Listen("tcp4", "0.0.0.0:0")
			if err != nil {
				t.Fatal(err)
			}
			proxy.Config.ConnState = func(_ net.Conn, s http.ConnState) {
				if s == http.StateNew {
					proxyConnections.Add(1)
				}
			}
			scheme := "http"
			if c.proxyTLS {
				scheme = "https"
				proxy.TLS = &tls.Config{Certificates: []tls.Certificate{proxyCA.cert}}
				proxy.StartTLS()
			} else {
				proxy.Start()
			}
			defer proxy.Close()
			proxyURL := scheme + "://proxy.test:" + strconv.Itoa(proxy.Listener.Addr().(*net.TCPAddr).Port)
			if c.fault == "sni-dns" || c.fault == "dns" {
				proxyURL = strings.Replace(proxyURL, "proxy.test", "does-not-resolve.test", 1)
			}
			var outlets []string
			var outletsMu sync.Mutex
			baseHandler := proxy.Config.Handler
			wrap := func(label string) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					outlet := label
					if sameProxyAddress && r.TLS.ServerName == "" {
						outlet = "B" // IP SAN on the same socket address as proxy.test.
					}
					outletsMu.Lock()
					outlets = append(outlets, outlet)
					outletsMu.Unlock()
					baseHandler.ServeHTTP(w, r)
				})
			}
			proxy.Config.Handler = wrap("A")
			var proxyBURL string
			if sameProxyAddress {
				proxyBURL = strings.Replace(proxyURL, "proxy.test", proxyIP, 1)
			} else if strings.HasPrefix(c.name, "sequence") || concurrentProxies || competingProxies {
				b := httptest.NewUnstartedServer(wrap("B"))
				if err := b.Listener.Close(); err != nil {
					t.Fatal(err)
				}
				b.Listener, err = net.Listen("tcp4", "0.0.0.0:0")
				if err != nil {
					t.Fatal(err)
				}
				b.Config.ConnState = proxy.Config.ConnState
				if c.proxyTLS {
					b.TLS = &tls.Config{Certificates: []tls.Certificate{proxyCA.cert}}
					b.StartTLS()
				} else {
					b.Start()
				}
				defer b.Close()
				proxyBURL = scheme + "://proxy.test:" + strconv.Itoa(b.Listener.Addr().(*net.TCPAddr).Port)
			}
			spec := &api.SecurityProfileSpec{}
			raw := fmt.Sprintf(
				`{"rules":[{"name":"proxy","match":[{"domains":["origin.test"],"ports":[%s]}],"actions":{"proxy":{"url":%q},"headerManipulation":{"set":[{"name":"x-egress-route","value":"payments"}]}}}]}`,
				originPort,
				proxyURL,
			)
			if c.passthrough {
				raw = fmt.Sprintf(
					`{"rules":[{"name":"proxy","match":[{"domains":["origin.test"],"ports":[%s]}],"actions":{"proxy":{"url":%q},"tls":{"action":"Passthrough"}}}]}`,
					originPort,
					proxyURL,
				)
			}
			if err := json.Unmarshal([]byte(raw), spec); err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(c.name, "only_proxy") {
				spec.Rules[0].Actions.HeaderManipulation = nil
			}
			if ordinary {
				spec.Rules[0].Actions.Proxy = nil
			}
			if applicationConnect {
				// This is an ordinary explicit-proxy CONNECT, with no managed
				// actions.proxy policy. The gateway must preserve the base route.
				spec.Rules = nil
			}
			if proxyBURL != "" {
				second := *spec.Rules[0].DeepCopy()
				second.Name = "B"
				second.Actions.Proxy.URL = proxyBURL
				if !competingProxies {
					spec.Rules[0].Match[0].Paths = []api.PathMatch{{Type: api.PathMatchTypeExact, Value: "/a"}}
					second.Match[0].Paths = []api.PathMatch{{Type: api.PathMatchTypeExact, Value: "/b"}}
				}
				spec.Rules = append(spec.Rules, second)
			}
			configureProxyChain(c.name, spec)
			sni, err := policy.CompileSNIRules(spec.Rules)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := securityProfilePayload(
				&securityv1.SecurityProfile{
					Name:      "profile",
					Namespace: "ns",
					Uid:       "profile",
					SniPolicy: sni,
					TcpPolicy: &securityv1.TCPPolicy{},
				},
				spec,
			)
			if err != nil {
				t.Fatal(err)
			}
			directory := t.TempDir()
			profiles := []*securityv1.SecurityProfile{wire}
			if c.fault == "sni-origin-deny" || c.name == "passthrough_proxy_ip_as_origin_denied" {
				cidr := "192.0.2.10/32"
				if c.name == "passthrough_proxy_ip_as_origin_denied" {
					cidr = proxyIP + "/32"
				}
				prior := &securityv1.SecurityProfile{
					Name:      "prior",
					Uid:       "prior",
					Namespace: "ns",
					TcpPolicy: &securityv1.TCPPolicy{Rules: []*securityv1.TCPRule{{
						Name:   "deny-origin",
						Match:  []*securityv1.TCPMatch{{Cidrs: []string{cidr}}},
						Action: securityv1.TCPAction_TCP_ACTION_DENY,
					}}},
				}
				profiles = []*securityv1.SecurityProfile{prior, wire}
			}
			porterPort, ads, stopPorter := nativeLivePorter(t, projector, directory, profiles...)
			edge := nativeHBONECertificates(t)
			regs, err := wiring.BuildValidationFilters()
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(c.name, "signed_query") {
				for i := range regs {
					if regs[i].Name == headermutation.FilterName {
						original := regs[i].New
						regs[i].New = func(cfg filter.ErasedRuleConfig) filter.Filter { return nativeQuerySigner{original(cfg)} }
					}
				}
			}
			loaded, err := securityprofile.FromXDS(wire, "", regs)
			if err != nil {
				t.Fatal(err)
			}
			rpc, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			server := grpc.NewServer()
			defer server.Stop()
			dns := dnsclient.NewClient(
				dnsclient.LookupFunc(
					func(_ context.Context, host string, _ dnsclient.Family) (dnsclient.LookupResult, error) {
						ip := netip.MustParseAddr(proxyIP)
						switch host {
						case "origin.test":
							// The proxy fixture dials the separate origin listener.
						default:
							return dnsclient.LookupResult{}, fmt.Errorf("unexpected fixture DNS name %q", host)
						}
						return dnsclient.LookupResult{Addresses: []netip.Addr{ip}, TTL: time.Minute}, nil
					},
				),
				time.Second,
			)
			epe := extproc.NewServer(extproc.ServerDeps{Registrations: regs,
				Resolve:          securityprofile.NewResolver(nativeProfileStore{loaded}, regs, nil, nil),
				AuthorizeRequest: egressauthz.NewAggregate(dns).Authorize})
			extservice.RegisterExternalProcessorServer(server, nativeVerdictServer{epe, c.fault})
			go func() { discardTestErr(server.Serve(rpc)) }()
			originTrust, proxyTrust := originCA.pem, proxyCA.pem
			if c.fault == "proxy-ca" || c.fault == "sni-proxy-ca" {
				proxyTrust = originCA.pem
			}
			if c.fault == "origin-ca" {
				originTrust = proxyCA.pem
			}
			if strings.Contains(c.name, "no_proxy_ca") || strings.HasSuffix(c.name, "no_ca") {
				proxyTrust = ""
			}
			gatewayConfig := &configv1.EgressGateway{
				EnableHostnameConnect: c.name == "http_hostname_connect",
				ExtProc: &configv1.ExtProcProvider{
					Service: "127.0.0.1",
					Port:    uint32(rpc.Addr().(*net.TCPAddr).Port),
				},
			}
			if strings.Contains(c.name, "no_primary") {
				gatewayConfig.ExtProc = nil
			}
			if strings.Contains(c.name, "header_skip") {
				gatewayConfig.ExtProc.Request = &configv1.ProcessingModeOptions{
					HeaderMode: configv1.HeaderSendMode_SKIP,
				}
			}
			var post *nativePostProcessor
			var additional []*configv1.ExtProcProvider
			if mcpBodyAllow || c.name == "ordinary_http_postprocessor" ||
				c.name == "proxy_response_only_processor" {
				post = &nativePostProcessor{
					mutateRequest: mcpBodyAllow || c.name == "ordinary_http_postprocessor",
				}
				listener, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				server := grpc.NewServer()
				defer server.Stop()
				extservice.RegisterExternalProcessorServer(server, post)
				go func() { discardTestErr(server.Serve(listener)) }()
				additional = []*configv1.ExtProcProvider{
					{Name: "post", Service: "127.0.0.1", Port: uint32(listener.Addr().(*net.TCPAddr).Port)},
				}
				if c.name == "proxy_response_only_processor" {
					additional[0].Request = &configv1.ProcessingModeOptions{HeaderMode: configv1.HeaderSendMode_SKIP}
					additional[0].Response = &configv1.ProcessingModeOptions{HeaderMode: configv1.HeaderSendMode_SEND}
				}
			}
			var gatewayACL *configv1.EgressAuthorization
			if c.fault == "sni-proxy-deny" || c.fault == "acl" {
				gatewayACL = &configv1.EgressAuthorization{DeniedCidrs: []string{proxyIP + "/32"}}
			}
			resources, err := networking.Build(networking.Inputs{
				EgressAuthorization: gatewayACL,
				Gateway:             model.Gateway{Namespace: "ns", Name: "egress", Config: gatewayConfig},
				AdditionalExtProcs:  additional,
				TrustDomain:         "cluster.local",
				UpstreamTrustBundle: originTrust,
				ProxyTrustBundle:    proxyTrust,
			})
			if err != nil {
				t.Fatal(err)
			}
			address := nativeEnvoyFixture(t, binary, directory, resources, gatewayCA, porterPort, edge)
			conn, err := net.DialTimeout("tcp", address, 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if closeErr := conn.Close(); closeErr != nil {
					t.Log(closeErr)
				}
			}()
			if err := conn.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
				t.Fatal(err)
			}
			hbone := tls.Client(
				conn,
				&tls.Config{
					RootCAs:      edge.roots,
					Certificates: []tls.Certificate{edge.client},
					ServerName:   "gateway.test",
				},
			)
			if err = hbone.Handshake(); err != nil {
				t.Fatal(err)
			}
			conn = hbone
			// CONNECT establishes the fixture's authenticated connection boundary.
			destination := "192.0.2.10:" + originPort
			if c.name == "http_hostname_connect" || c.name == "http_hostname_disabled" {
				// The inner HTTP Host still selects origin.test through the proxy.
				destination = net.JoinHostPort("a.test", originPort)
			}
			if direct {
				destination = net.JoinHostPort(proxyIP, originPort)
			}
			if applicationConnect {
				destination = net.JoinHostPort(proxyIP, strconv.Itoa(proxy.Listener.Addr().(*net.TCPAddr).Port))
			}
			if _, err := fmt.Fprintf(
				conn,
				"CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n",
				destination,
				destination,
			); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(conn)
			response, err := http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
			if c.name == "http_hostname_disabled" {
				if err != nil || response.StatusCode != http.StatusInternalServerError {
					t.Fatalf("expected rejection of hostname CONNECT by default: %v %v", response, err)
				}
				return
			}
			if err != nil || response.StatusCode != 200 {
				t.Fatalf("outer CONNECT: %v %v", response, err)
			}
			if ads.requests.Load() < 2 {
				t.Fatalf("Porter did not fetch workload and compiled profile over ADS: %d", ads.requests.Load())
			}
			if ordinary || applicationConnect {
				// The established tunnel must carry these requests even if Porter
				// becomes unavailable immediately after CONNECT authorization.
				if err := stopPorter(); err != nil {
					t.Fatal(err)
				}
			}
			if applicationConnect || c.name == "managed_connect_denied" {
				if _, err := fmt.Fprintf(
					conn,
					"CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n",
					originAuthority,
					originAuthority,
				); err != nil {
					t.Fatal(err)
				}
				response, err = http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
				if c.name == "managed_connect_denied" {
					if err != nil || response.StatusCode != 403 || proxyConnections.Load() != 0 ||
						originCalls.Load() != 0 {
						t.Fatalf(
							"managed CONNECT: response=%v error=%v proxySockets=%d originCalls=%d",
							response,
							err,
							proxyConnections.Load(),
							originCalls.Load(),
						)
					}
					return
				}
				if err != nil || response.StatusCode != 200 {
					t.Fatalf("unmanaged application CONNECT: %v %v", response, err)
				}
				if connects.Load() != 1 || proxyConnections.Load() != 1 {
					t.Fatalf("CONNECT=%d proxySockets=%d", connects.Load(), proxyConnections.Load())
				}
				return
			}
			if c.originTLS {
				roots := gatewayCA.roots
				if c.passthrough {
					roots = originCA.roots
				}
				tlsConfig := &tls.Config{RootCAs: roots, ServerName: "origin.test"}
				if concurrentProxies {
					tlsConfig.NextProtos = []string{"h2"}
				}
				secure := tls.Client(conn, tlsConfig)
				conn = secure
				if err = secure.Handshake(); err != nil {
					if strings.HasPrefix(c.fault, "sni-") {
						var timeout net.Error
						if errors.As(err, &timeout) && timeout.Timeout() {
							t.Fatal("proxy failure did not close promptly")
						}
						if (c.fault == "sni-origin-deny" || c.fault == "sni-proxy-deny") &&
							proxyConnections.Load() != 0 {
							t.Fatalf("gateway denial opened %d proxy sockets", proxyConnections.Load())
						}
						if originCalls.Load() != 0 || connects.Load() != 0 {
							t.Fatal("proxy failure reached origin")
						}
						return
					}
					t.Fatal(err)
				}
				if strings.HasPrefix(c.fault, "sni-") {
					t.Fatal("SNI proxy unexpectedly completed TLS")
				}
				if concurrentProxies {
					if protocol := secure.ConnectionState().NegotiatedProtocol; protocol != "h2" {
						t.Fatalf("gateway negotiated %q, want h2", protocol)
					}
					client, err := (&http2.Transport{}).NewClientConn(secure)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { discardTestErr(client.Close()) }()
					get := func(path string) io.ReadCloser {
						t.Helper()
						req, err := http.NewRequestWithContext(
							t.Context(),
							http.MethodGet,
							"https://"+originAuthority+path,
							nil,
						)
						if err != nil {
							t.Fatal(err)
						}
						req.Header.Set("X-Agentio-Proxy-Trace", "kept")
						req.Header.Set("X-Agentio-Sandbox-Id", "business-id")
						resp, err := client.RoundTrip(req)
						if err != nil {
							t.Fatal(err)
						}
						if resp.StatusCode != http.StatusOK {
							discardTestErr(resp.Body.Close())
							t.Fatalf("%s: %s", path, resp.Status)
						}
						return resp.Body
					}
					// Keep /a active while /b selects a different proxy on the same HTTP/2 connection.
					first := get("/a")
					defer func() { discardTestErr(first.Close()) }()
					second := get("/b")
					defer func() { discardTestErr(second.Close()) }()
					if body, err := io.ReadAll(second); err != nil || string(body) != "origin" {
						t.Fatalf("/b response = %q, err = %v", body, err)
					}
					outletsMu.Lock()
					got := strings.Join(outlets, ",")
					outletsMu.Unlock()
					if got != "A,B" || connects.Load() != 2 {
						t.Fatalf("proxy outlets = %s, CONNECT count = %d, want A,B and 2", got, connects.Load())
					}
					close(release)
					if body, err := io.ReadAll(first); err != nil || string(body) != "origin" {
						t.Fatalf("/a response = %q, err = %v", body, err)
					}
					return
				}
				reader = bufio.NewReader(conn)
			}
			method, body := "GET", ""
			if c.fault == "mcp" || waitForMCP || c.name == "proxy_before_mcp_deny" {
				method = "POST"
				body = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exec"}}`
			}
			paths := []string{"/v1?q=1"}
			if strings.HasPrefix(c.name, "signed_query") {
				paths = []string{
					"/?AccessKeyId=old&Action=DescribeRegions&Signature=old&SignatureMethod=HMAC-SHA1&SignatureVersion=1.0",
				}
			}
			if strings.HasPrefix(c.name, "absolute_") {
				originScheme := "http"
				if c.originTLS {
					originScheme = "https"
				}
				paths = []string{originScheme + "://" + originAuthority + "/v1?q=1"}
			}
			if c.name == "large_upload" {
				method = "POST"
				body = strings.Repeat("u", 1<<20)
			}
			if proxyBURL != "" && !competingProxies {
				paths = []string{"/a", "/b", "/a"}
			}
			requestHost := originAuthority
			if c.name == "https_http" || c.name == "http_http" {
				// The observed destination supplies the port even when Host omits it.
				requestHost = "origin.test"
			}
			var originPeers []string
			for _, path := range paths {
				if withTrailers {
					method = "POST"
					if _, err := fmt.Fprintf(
						conn,
						"POST %s HTTP/1.1\r\nHost: %s\r\nx-agentio-proxy-trace: kept\r\nx-agentio-sandbox-id: business-id\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sent\r\n\r\n5\r\nhello\r\n0\r\nX-Sent: done\r\n\r\n",
						path,
						originAuthority,
					); err != nil {
						t.Fatal(err)
					}
				} else {
					sendBody := body
					if waitForMCP {
						sendBody = ""
					}
					if _, err := fmt.Fprintf(
						conn,
						"%s %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nMcp-Protocol-Version: 2025-06-18\r\nContent-Length: %d\r\nx-agentio-proxy-trace: kept\r\nx-agentio-sandbox-id: business-id\r\nproxy-authorization: fixture\r\nx-envoy-original-dst-host: 127.0.0.1:1\r\n\r\n%s",
						method,
						path,
						requestHost,
						len(body),
						sendBody,
					); err != nil {
						t.Fatal(err)
					}
					if waitForMCP {
						time.Sleep(30 * time.Millisecond)
						if proxyConnections.Load() != 0 {
							t.Fatal("proxy dial before final MCP body verdict")
						}
						if _, err := io.WriteString(conn, body); err != nil {
							t.Fatal(err)
						}
					}
				}
				response, err = http.ReadResponse(reader, &http.Request{Method: method})
				if err != nil {
					t.Fatal(err)
				}
				if proxyBURL != "" && c.originTLS {
					originPeers = append(originPeers, response.Header.Get("X-Origin-Peer"))
				}
				if c.name == "cancel" {
					if closeErr := conn.Close(); closeErr != nil {
						t.Log(closeErr)
					}
					select {
					case <-canceled:
					case <-time.After(2 * time.Second):
						t.Fatal("origin was not canceled")
					}
					return
				}
				var source io.Reader = response.Body
				if c.name == "sse" {
					stream := bufio.NewReader(response.Body)
					first, err := stream.ReadString('\n')
					if err != nil || first != "data: one\n" {
						t.Fatalf("SSE first event=%q %v", first, err)
					}
					source = stream
					close(release)
				}
				payload, err := io.ReadAll(source)
				if closeErr := response.Body.Close(); closeErr != nil {
					t.Log(closeErr)
				}
				if c.name == "truncated" {
					if err == nil {
						t.Fatal("truncated response succeeded")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				want := 200
				if c.fault == "block" || c.fault == "mcp" || c.fault == "acl" {
					want = 403
				} else if c.fault != "" {
					want = 503
				}
				if response.StatusCode != want {
					t.Fatalf("status %d want %d: %s", response.StatusCode, want, payload)
				}
				if c.name == "proxy_response_only_processor" && response.Header.Get("x-post-response") != "kept" {
					t.Fatal("response-only additional processor was restricted")
				}
				if c.fault == "block" || c.fault == "mcp" || direct {
					if proxyConnections.Load() != 0 {
						t.Fatalf("unexpected proxy sockets: %d", proxyConnections.Load())
					}
				}
				if c.fault == "invalid-scheme" || c.fault == "missing-pin" || c.fault == "empty-pin" ||
					c.fault == "missing-proxy-name" ||
					c.fault == "acl" ||
					c.fault == "dns" {
					if proxyConnections.Load() != 0 {
						t.Fatalf("invalid verdict opened %d proxy sockets", proxyConnections.Load())
					}
				}
				if c.fault != "" && originCalls.Load() != 0 {
					t.Fatal("failed proxy reached origin")
				}
				expected := "origin"
				if c.name == "large_response" {
					expected = strings.Repeat("r", 2<<20)
				}
				if c.name == "sse" {
					expected = "\ndata: two\n\n"
				}
				if c.fault == "" && string(payload) != expected {
					t.Fatalf("response %q originCalls %d", payload, originCalls.Load())
				}
				if withTrailers && response.Trailer.Get("X-End") != "done" {
					t.Fatalf("response trailers=%v", response.Trailer)
				}
			}
			if c.fault == "" && originCalls.Load() != int64(len(paths)) {
				t.Fatalf("origin calls=%d", originCalls.Load())
			}
			if waitForMCP && connects.Load() != 1 {
				t.Fatalf("proxy CONNECTs=%d want 1 after MCP allowed the body", connects.Load())
			}
			if c.fault == "" && !direct {
				outletsMu.Lock()
				actual := strings.Join(outlets, ",")
				outletsMu.Unlock()
				wantOutlets, wantSockets := "A", int64(1)
				if proxyBURL != "" && !competingProxies {
					wantOutlets, wantSockets = "A,B,A", 2
				}
				if wantSockets == 2 && c.originTLS {
					wantOutlets = "A,B" // One CONNECT per tunnel, with the third request back on A.
					if originPeers[0] == "" || originPeers[1] == "" || originPeers[0] == originPeers[1] ||
						originPeers[0] != originPeers[2] {
						t.Fatalf("origin peers for A,B,A = %v", originPeers)
					}
				}
				if actual != wantOutlets || proxyConnections.Load() != wantSockets {
					t.Fatalf(
						"outlets=%s proxySockets=%d, want %s on %d sockets",
						actual,
						proxyConnections.Load(),
						wantOutlets,
						wantSockets,
					)
				}
			}
			t.Logf(
				"origin=%d proxySockets=%d CONNECT=%d proxyIP=%s",
				originCalls.Load(),
				proxyConnections.Load(),
				connects.Load(),
				proxyIP,
			)
			if post != nil && post.calls.Load() != 1 {
				t.Fatalf("post processor calls=%d want 1", post.calls.Load())
			}
		})
	}
}

func configureProxyChain(name string, spec *api.SecurityProfileSpec) {
	if len(spec.Rules) != 1 {
		return
	}
	proxy := &spec.Rules[0]
	other := api.SecurityRule{Name: "other", Match: proxy.Match}
	switch name {
	case "mcp_body_deny":
		proxy.Actions.MCPToolPolicy = &api.MCPToolPolicySpec{DefaultAction: "deny"}
		return
	case "mcp_body_allow_post_observer":
		proxy.Actions.MCPToolPolicy = &api.MCPToolPolicySpec{DefaultAction: "allow"}
		return
	case "header_proxy_bypass":
		proxy.Actions.Bypass = true
		return
	case "mcp_deny_before_proxy", "proxy_before_mcp_deny":
		other.Actions.MCPToolPolicy = &api.MCPToolPolicySpec{DefaultAction: "deny"}
	case "mcp_allow_before_proxy":
		other.Actions.MCPToolPolicy = &api.MCPToolPolicySpec{DefaultAction: "allow"}
	case "block_before_proxy", "later_block":
		other.Actions.Block = &api.BlockAction{}
	case "bypass_before_proxy", "proxy_before_bypass":
		other.Actions.Bypass = true
	case "header_before_proxy", "proxy_before_header":
		other.Actions.HeaderManipulation = proxy.Actions.HeaderManipulation
		proxy.Actions.HeaderManipulation = nil
	default:
		return
	}
	if strings.HasSuffix(name, "_before_proxy") {
		spec.Rules = []api.SecurityRule{other, *proxy}
	} else {
		spec.Rules = append(spec.Rules, other)
	}
}

func nativeLivePorter(
	t *testing.T,
	binary, directory string,
	profiles ...*securityv1.SecurityProfile,
) (int, *nativeADS, func() error) {
	t.Helper()
	certificate := nativeADSCertificate(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{certificate.cert}})),
	)
	records := map[string]*anypb.Any{}
	binding := &extensionsv1.PolicyReference{TypeUrl: model.SecurityProfileType}
	for _, profile := range profiles {
		name := "namespaced/ns/" + profile.Name
		record, err := anypb.New(profile)
		if err != nil {
			t.Fatal(err)
		}
		records[name] = record
		binding.Resources = append(
			binding.Resources,
			&extensionsv1.PolicyResourceReference{Name: name, Uid: profile.Uid},
		)
	}
	reference, err := anypb.New(binding)
	if err != nil {
		t.Fatal(err)
	}
	workload, err := anypb.New(&workloadv1.Workload{
		Uid:            "Kubernetes//Pod/ns/pod",
		Name:           "pod",
		Namespace:      "ns",
		TrustDomain:    "cluster.local",
		ServiceAccount: "default",
		Extensions:     []*workloadv1.Extension{{Name: "security-profile-reference", Config: reference}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ads := &nativeADS{workload: workload, profiles: records}
	t.Cleanup(func() { t.Logf("ADS subscription batches=%d", ads.requests.Load()) })
	discoveryservice.RegisterAggregatedDiscoveryServiceServer(server, ads)
	go func() { discardTestErr(server.Serve(listener)) }()
	t.Cleanup(server.Stop)
	rootPath, tokenPath, readyPath := filepath.Join(
		directory,
		"ads-root.pem",
	), filepath.Join(
		directory,
		"ads-token",
	), filepath.Join(
		directory,
		"porter.address",
	)
	if err = os.WriteFile(rootPath, []byte(certificate.pem), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(tokenPath, []byte("native-fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	logs, err := os.Create(filepath.Join(directory, "porter.log"))
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(binary, "127.0.0.1:0", listener.Addr().String(), rootPath, tokenPath, readyPath)
	command.Stdout, command.Stderr = logs, logs
	if err = command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		discardTestErr(command.Process.Kill())
		discardTestErr(command.Wait())
		discardTestErr(logs.Close())
		if t.Failed() {
			data, readErr := os.ReadFile(filepath.Join(directory, "porter.log"))
			discardTestErr(readErr)
			t.Log(string(data))
		}
	})
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		data, err := os.ReadFile(readyPath)
		if err == nil {
			_, p, err := net.SplitHostPort(strings.TrimSpace(string(data)))
			if err != nil {
				t.Fatal(err)
			}
			port, err := strconv.Atoi(p)
			if err != nil {
				t.Fatal(err)
			}
			return port, ads, command.Process.Kill
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("live Porter did not start")
	return 0, nil, nil
}

func nativeADSCertificate(t *testing.T) nativeCert {
	t.Helper()
	ca := nativeCertificate(t, "ads-root")
	parent, err := x509.ParseCertificate(ca.cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, parent, &key.PublicKey, ca.cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	private := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
	pair, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), private)
	if err != nil {
		t.Fatal(err)
	}
	return nativeCert{cert: pair, pem: ca.pem, key: string(private), roots: ca.roots}
}

func nativeEnvoyFixture(
	t *testing.T,
	binary, directory string,
	resources []model.Resource,
	certificate nativeCert,
	porterPort int,
	edge nativeHBONE,
) string {
	t.Helper()
	messages := map[string]map[string]any{}
	routes := map[string]map[string]any{}
	extensions := map[string]any{}
	clusters := []any{}
	for _, r := range resources {
		data, err := protojson.Marshal(r.Value)
		if err != nil {
			t.Fatal(err)
		}
		var value map[string]any
		if err = json.Unmarshal(data, &value); err != nil {
			t.Fatal(err)
		}
		delete(value, "@type")
		name, _ := value["name"].(string)
		switch r.Key.TypeURL {
		case model.ClusterType:
			if name == networking.PorterCluster {
				socket := value["loadAssignment"].(map[string]any)["endpoints"].([]any)[0].(map[string]any)["lbEndpoints"].([]any)[0].(map[string]any)["endpoint"].(map[string]any)["address"].(map[string]any)["socketAddress"].(map[string]any)
				socket["portValue"] = porterPort
			}
			if name == networking.PorterCluster || strings.HasPrefix(name, "agentio.proxy.") ||
				strings.HasPrefix(name, "agentio.additional-ext-proc.") ||
				name == networking.MainInternal ||
				name == networking.TCPPassthrough ||
				name == networking.MainForward ||
				name == networking.ExtProcCluster ||
				name == networking.PassthroughCluster ||
				name == networking.TLSPassthrough ||
				name == networking.TLSConnectOriginate ||
				name == networking.WSSOriginate ||
				name == networking.TLSProxyOriginate {
				clusters = append(clusters, value)
			}
		case model.ListenerType:
			messages[name] = value
		case model.RouteType:
			routes[name] = value
		default:
			if typed, ok := value["typedConfig"]; ok {
				extensions[name] = typed
			}
		}
	}
	connect := messages[networking.ConnectTerminate]
	chains := connect["filterChains"].([]any)
	manager := chains[0].(map[string]any)["filters"].([]any)[0].(map[string]any)["typedConfig"].(map[string]any)
	all := manager["httpFilters"].([]any)
	selected := []any{all[0]}
	for _, filter := range all {
		n := filter.(map[string]any)["name"]
		if n == "envoy.filters.http.ext_proc" || n == "agentio.connect_workload" ||
			n == "agentio.connection_policy_store" ||
			n == "agentio.connect_policy" ||
			n == "envoy.filters.http.local_ratelimit" ||
			n == "envoy.filters.http.router" {
			selected = append(selected, filter)
		}
	}
	manager["httpFilters"] = selected
	chains[0].(map[string]any)["transportSocket"] = map[string]any{
		"name": "envoy.transport_sockets.tls",
		"typedConfig": map[string]any{
			"@type":                    "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
			"requireClientCertificate": true,
			"commonTlsContext": map[string]any{
				"alpnProtocols": []any{"h2", "http/1.1"},
				"tlsCertificates": []any{
					map[string]any{
						"certificateChain": map[string]any{"inlineString": edge.chain},
						"privateKey":       map[string]any{"inlineString": edge.key},
					},
				},
				"validationContext": map[string]any{"trustedCa": map[string]any{"inlineString": edge.root}},
			},
		},
	}
	connect["address"] = map[string]any{"socketAddress": map[string]any{"address": "127.0.0.1", "portValue": 0}}
	delete(connect, "connectionBalanceConfig")
	listeners := []any{connect, messages[networking.MainInternal], messages[networking.MainForward]}
	if passthrough := messages[networking.TCPPassthrough]; passthrough != nil {
		listeners = append(listeners, passthrough)
	}
	if tunnel := messages[networking.UpstreamProxyTunnel]; tunnel != nil {
		listeners = append(listeners, tunnel)
	}
	downstream := map[string]any{
		"name": "envoy.transport_sockets.tls",
		"typedConfig": map[string]any{
			"@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
			"commonTlsContext": map[string]any{
				"alpnProtocols": []any{"h2", "http/1.1"},
				"tlsCertificates": []any{
					map[string]any{
						"certificateChain": map[string]any{"inlineString": certificate.pem},
						"privateKey":       map[string]any{"inlineString": certificate.key},
					},
				},
			},
		},
	}
	for _, l := range listeners {
		for _, chain := range l.(map[string]any)["filterChains"].([]any) {
			ch := chain.(map[string]any)
			if ch["name"] == "tls-terminate" {
				ch["transportSocket"] = downstream
			}
		}
	}
	var inline func(any)
	inline = func(v any) {
		switch value := v.(type) {
		case []any:
			for _, item := range value {
				inline(item)
			}
		case map[string]any:
			if rds, ok := value["rds"].(map[string]any); ok {
				value["routeConfig"] = routes[rds["routeConfigName"].(string)]
				delete(value, "rds")
			}
			if _, ok := value["configDiscovery"]; ok {
				if config, found := extensions[value["name"].(string)]; found {
					value["typedConfig"] = config
					delete(value, "configDiscovery")
				}
			}
			for _, item := range value {
				inline(item)
			}
		}
	}
	bootstrap := map[string]any{
		"admin": map[string]any{
			"address": map[string]any{"socketAddress": map[string]any{"address": "127.0.0.1", "portValue": 0}},
		},
		"bootstrapExtensions": []any{
			map[string]any{
				"name": "envoy.bootstrap.dynamic_modules",
				"typedConfig": map[string]any{
					"@type":         "type.googleapis.com/envoy.extensions.bootstrap.dynamic_modules.v3.DynamicModuleBootstrapExtension",
					"extensionName": "agentio.dns_lifecycle",
					"dynamicModuleConfig": map[string]any{
						"name":       "envoy_agentio_connection_policy",
						"doNotClose": true,
						"module": map[string]any{
							"local": map[string]any{"filename": "/usr/local/lib/libenvoy_agentio_connection_policy.so"},
						},
					},
				},
			},
			map[string]any{
				"name": "envoy.bootstrap.internal_listener",
				"typedConfig": map[string]any{
					"@type": "type.googleapis.com/envoy.extensions.bootstrap.internal_listener.v3.InternalListener",
				},
			},
		},
		"staticResources": map[string]any{"listeners": listeners, "clusters": clusters},
	}
	inline(bootstrap)
	data, err := json.Marshal(bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "envoy.json")
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	log, err := os.Create(filepath.Join(directory, "envoy.log"))
	if err != nil {
		t.Fatal(err)
	}
	adminPath := filepath.Join(directory, "admin.address")
	concurrency := os.Getenv("AGENTIO_TEST_ENVOY_CONCURRENCY")
	if concurrency == "" {
		concurrency = "1"
	}
	command := exec.Command(
		binary,
		"-c",
		path,
		"--concurrency",
		concurrency,
		"--disable-hot-restart",
		"--admin-address-path",
		adminPath,
		"--log-level",
		"debug",
	)
	command.Stdout, command.Stderr = log, log
	if err = command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		discardTestErr(command.Process.Kill())
		discardTestErr(command.Wait())
		discardTestErr(log.Close())
		if t.Failed() {
			b, readErr := os.ReadFile(filepath.Join(directory, "envoy.log"))
			discardTestErr(readErr)
			t.Log(string(b))
		}
	})
	client := &http.Client{Timeout: time.Second}
	defer client.CloseIdleConnections()
	for deadline := time.Now().Add(12 * time.Second); time.Now().Before(deadline); {
		b, err := os.ReadFile(adminPath)
		if err == nil {
			resp, e := client.Get("http://" + strings.TrimSpace(string(b)) + "/listeners?format=json")
			if e == nil {
				var listing map[string]any
				decodeErr := json.NewDecoder(resp.Body).Decode(&listing)
				if closeErr := resp.Body.Close(); closeErr != nil {
					t.Log(closeErr)
				}
				if decodeErr == nil {
					if statuses, ok := listing["listener_statuses"].([]any); ok {
						for _, s := range statuses {
							status := s.(map[string]any)
							if status["name"] == networking.ConnectTerminate {
								socket := status["local_address"].(map[string]any)["socket_address"].(map[string]any)
								return net.JoinHostPort(socket["address"].(string), fmt.Sprint(socket["port_value"]))
							}
						}
					}
				}
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatal("fixture Envoy failed to start")
	return ""
}
