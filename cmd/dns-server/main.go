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
	"net"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthv1 "google.golang.org/grpc/health/grpc_health_v1"

	dnsv1 "github.com/openkruise/agentio/api/dns/v1"
	"github.com/openkruise/agentio/pkg/dns"
	dnsserver "github.com/openkruise/agentio/pkg/dns/server"
	"github.com/openkruise/agentio/pkg/log"
)

var dnsLog = log.New("dns-server")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := run(ctx); err != nil {
		dnsLog.Error("DNS server failed", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	listen := flag.String("listen", ":8053", "gRPC listen address")
	upstream := flag.String("upstream", "", "comma-separated DNS IP:port servers; empty uses resolv.conf")
	timeout := flag.Duration("lookup-timeout", time.Second, "total upstream lookup deadline")
	capacity := flag.Int("cache-capacity", 100000, "maximum cached sandbox/hostname/family entries")
	flag.Parse()
	if *timeout <= 0 {
		return fmt.Errorf("lookup-timeout must be positive")
	}
	var servers []string
	if *upstream != "" {
		for address := range strings.SplitSeq(*upstream, ",") {
			address = strings.TrimSpace(address)
			host, port, err := net.SplitHostPort(address)
			if err != nil || net.ParseIP(host) == nil || port == "" {
				return fmt.Errorf("upstream must contain DNS IP:port endpoints: %q", address)
			}
			servers = append(servers, address)
		}
	}
	pool, err := dns.NewPool(dns.NewTransport(servers, *timeout), *timeout, *capacity)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	server, status := newGRPCServer(pool)
	go func() {
		<-ctx.Done()
		status.Shutdown()
		timer := time.AfterFunc(5*time.Second, server.Stop)
		defer timer.Stop()
		server.GracefulStop()
	}()
	dnsLog.Info("DNS gRPC server listening", "address", listener.Addr(), "upstream", servers,
		"cacheCapacity", *capacity)
	return server.Serve(listener)
}

func newGRPCServer(pool *dns.Pool) (*grpc.Server, *health.Server) {
	// Reuse worker stacks for unary lookups. gRPC can still start more handlers when these are busy.
	server := grpc.NewServer(grpc.NumStreamWorkers(uint32(runtime.GOMAXPROCS(0))))
	dnsv1.RegisterDNSServiceServer(server, dnsserver.New(pool))
	status := health.NewServer()
	status.SetServingStatus("", healthv1.HealthCheckResponse_SERVING)
	status.SetServingStatus(dnsv1.DNSService_ServiceDesc.ServiceName, healthv1.HealthCheckResponse_SERVING)
	healthv1.RegisterHealthServer(server, status)
	return server, status
}
