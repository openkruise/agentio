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
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	servicev3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/openkruise/agentio/test/fixtures/httpcallout"
)

type processorConfig struct {
	requestHeaders  map[string]string
	responseHeaders map[string]string
	chainName       string
}

func configFromEnvironment(getenv func(string) string) processorConfig {
	return processorConfig{
		chainName:       getenv("CHAIN_NAME"),
		requestHeaders:  parseHeaderPairs(getenv("REQUEST_HEADERS_TO_ADD")),
		responseHeaders: parseHeaderPairs(getenv("RESPONSE_HEADERS_TO_ADD")),
	}
}

func parseHeaderPairs(value string) map[string]string {
	result := make(map[string]string)
	for _, pair := range strings.Split(value, ",") {
		key, headerValue, found := strings.Cut(strings.TrimSpace(pair), "=")
		key = strings.ToLower(strings.TrimSpace(key))
		if !found || key == "" {
			continue
		}
		result[key] = strings.TrimSpace(headerValue)
	}
	return result
}

type processor struct {
	servicev3.UnimplementedExternalProcessorServer
	config    processorConfig
	bodyCalls atomic.Uint64
}

func (p *processor) Process(stream servicev3.ExternalProcessor_ProcessServer) error {
	for {
		request, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return status.Errorf(codes.Unknown, "receive processing request: %v", err)
		}
		if err := stream.Send(p.responseFor(request)); err != nil {
			return err
		}
	}
}

func (p *processor) responseFor(request *servicev3.ProcessingRequest) *servicev3.ProcessingResponse {
	if p.config.chainName != "" {
		return p.chainResponse(request)
	}
	switch request.Request.(type) {
	case *servicev3.ProcessingRequest_RequestHeaders:
		return &servicev3.ProcessingResponse{Response: &servicev3.ProcessingResponse_RequestHeaders{
			RequestHeaders: headerResponse(p.config.requestHeaders),
		}}
	case *servicev3.ProcessingRequest_ResponseHeaders:
		return &servicev3.ProcessingResponse{Response: &servicev3.ProcessingResponse_ResponseHeaders{
			ResponseHeaders: headerResponse(p.config.responseHeaders),
		}}
	case *servicev3.ProcessingRequest_RequestBody:
		return &servicev3.ProcessingResponse{Response: &servicev3.ProcessingResponse_RequestBody{
			RequestBody: &servicev3.BodyResponse{Response: &servicev3.CommonResponse{}},
		}}
	case *servicev3.ProcessingRequest_ResponseBody:
		return &servicev3.ProcessingResponse{Response: &servicev3.ProcessingResponse_ResponseBody{
			ResponseBody: &servicev3.BodyResponse{Response: &servicev3.CommonResponse{}},
		}}
	case *servicev3.ProcessingRequest_RequestTrailers:
		return &servicev3.ProcessingResponse{Response: &servicev3.ProcessingResponse_RequestTrailers{
			RequestTrailers: &servicev3.TrailersResponse{HeaderMutation: &servicev3.HeaderMutation{}},
		}}
	case *servicev3.ProcessingRequest_ResponseTrailers:
		return &servicev3.ProcessingResponse{Response: &servicev3.ProcessingResponse_ResponseTrailers{
			ResponseTrailers: &servicev3.TrailersResponse{HeaderMutation: &servicev3.HeaderMutation{}},
		}}
	default:
		return &servicev3.ProcessingResponse{}
	}
}

func headerResponse(headers map[string]string) *servicev3.HeadersResponse {
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	mutations := make([]*corev3.HeaderValueOption, 0, len(keys))
	for _, key := range keys {
		mutations = append(mutations, &corev3.HeaderValueOption{Header: &corev3.HeaderValue{
			Key:      key,
			RawValue: []byte(headers[key]),
		}})
	}
	return &servicev3.HeadersResponse{Response: &servicev3.CommonResponse{
		HeaderMutation: &servicev3.HeaderMutation{SetHeaders: mutations},
	}}
}

func main() {
	port := flag.Int("port", 9002, "gRPC port")
	credentialPort := flag.Int(
		"credential-provider-port",
		0,
		"serve the credential-provider HTTP fixture instead of ext-proc",
	)
	calloutPort := flag.Int("http-callout-port", 0, "serve the HTTPCallout fixture instead of ext-proc")
	proxyOrigin := flag.String("forward-proxy-origin", "", "serve the forward proxy fixture for this origin host")
	calloutTransport := httpcallout.RegisterTransportFlags(flag.CommandLine)
	flag.Parse()
	if *proxyOrigin != "" {
		log.Fatalf("serve forward proxy: %v", serveForwardProxy(*proxyOrigin))
	}
	if *calloutPort != 0 {
		fixture := newCalloutFixture()
		server := &http.Server{
			Addr:              fmt.Sprintf(":%d", *calloutPort),
			Handler:           fixture,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      65 * time.Second,
			IdleTimeout:       90 * time.Second,
		}
		if err := calloutTransport.Configure(server); err != nil {
			log.Fatal(err)
		}
		fixture.observeConnections(server)
		log.Fatalf("serve HTTPCallout: %v", server.ListenAndServe())
	}
	if *credentialPort != 0 {
		log.Fatalf("serve credential provider: %v", serveCredentialProvider(*credentialPort))
	}

	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", *port))
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	server := grpc.NewServer(grpc.MaxConcurrentStreams(1000))
	servicev3.RegisterExternalProcessorServer(server, &processor{config: configFromEnvironment(os.Getenv)})
	serveError := make(chan error, 1)
	go func() { serveError <- server.Serve(listener) }()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	select {
	case err := <-serveError:
		if err != nil {
			log.Fatalf("serve ext-proc: %v", err)
		}
	case <-ctx.Done():
		stopped := make(chan struct{})
		go func() {
			server.GracefulStop()
			close(stopped)
		}()
		select {
		case <-stopped:
		case <-time.After(10 * time.Second):
			server.Stop()
		}
	}
}

// chainResponse exposes traversal and body delivery to the chain integration test.
func (p *processor) chainResponse(request *servicev3.ProcessingRequest) *servicev3.ProcessingResponse {
	name := p.config.chainName
	switch value := request.Request.(type) {
	case *servicev3.ProcessingRequest_RequestHeaders:
		headers := maps.Clone(p.config.requestHeaders)
		if headers == nil {
			headers = map[string]string{}
		}
		headers["x-chain-request"] = chainHeader(value.RequestHeaders.Headers, "x-chain-request") + "," + name
		response := &servicev3.ProcessingResponse{
			Response: &servicev3.ProcessingResponse_RequestHeaders{RequestHeaders: headerResponse(headers)},
		}
		if slices.Contains(strings.Split(chainHeader(value.RequestHeaders.Headers, "x-extproc-body"), ","), name) {
			response.ModeOverride = &extprocv3.ProcessingMode{
				RequestHeaderMode:  extprocv3.ProcessingMode_SEND,
				ResponseHeaderMode: extprocv3.ProcessingMode_SEND,
				RequestBodyMode:    extprocv3.ProcessingMode_BUFFERED,
			}
		}
		return response
	case *servicev3.ProcessingRequest_RequestBody:
		p.bodyCalls.Add(1)
		mutation := headerResponse(map[string]string{"x-chain-body-" + name: string(value.RequestBody.Body)}).Response
		return &servicev3.ProcessingResponse{
			Response: &servicev3.ProcessingResponse_RequestBody{
				RequestBody: &servicev3.BodyResponse{Response: mutation},
			},
		}
	case *servicev3.ProcessingRequest_ResponseHeaders:
		return &servicev3.ProcessingResponse{
			Response: &servicev3.ProcessingResponse_ResponseHeaders{ResponseHeaders: headerResponse(map[string]string{
				"x-chain-response": chainHeader(
					value.ResponseHeaders.Headers,
					"x-chain-response",
				) + "," + name,
				"x-chain-body-count-" + name: strconv.FormatUint(p.bodyCalls.Load(), 10),
			})},
		}
	default:
		return &servicev3.ProcessingResponse{}
	}
}

func chainHeader(headers *corev3.HeaderMap, name string) string {
	for _, h := range headers.GetHeaders() {
		if h.Key == name {
			if len(h.RawValue) > 0 {
				return string(h.RawValue)
			}
			return h.Value
		}
	}
	return ""
}
