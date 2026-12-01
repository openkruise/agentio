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

// Command dns-load measures the sandbox DNS gRPC service through real RPCs.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"slices"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	healthv1 "google.golang.org/grpc/health/grpc_health_v1"

	dnsv1 "github.com/openkruise/agentio/api/dns/v1"
	"github.com/openkruise/agentio/bench/load"
	"github.com/openkruise/agentio/pkg/log"
)

var loadLog = log.New("dns-load")

func main() {
	if err := run(); err != nil {
		loadLog.Error("DNS benchmark failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	target := flag.String("target", "dns-server:8053", "gRPC target")
	sandboxes := flag.Int("sandboxes", 1000, "distinct sandbox identities")
	domains := flag.Int("domains", 10, "hostnames per sandbox")
	hostname := flag.String("hostname", "", "fixed hostname instead of generated host-N.bench.test")
	family := flag.Int("family", 1, "0=dual stack, 1=IPv4, 2=IPv6")
	requests := flag.Int("requests", 200000, "total measured requests")
	concurrency := flag.Int("concurrency", 64, "concurrent RPC workers")
	connections := flag.Int("connections", 4, "shared gRPC connections")
	rate := flag.Int("rate", 0, "offered QPS; zero runs at closed-loop concurrency")
	duration := flag.Duration("duration", time.Minute, "measurement deadline")
	timeout := flag.Duration("timeout", 2*time.Second, "per-RPC timeout")
	warmup := flag.Bool("warmup", true, "resolve every key once before measuring")
	expected := flag.String("expect-ip", "192.0.2.7", "required address in every answer; empty disables address match")
	flag.Parse()
	if *sandboxes <= 0 || *domains <= 0 || *connections <= 0 || *family < 0 || *family > 2 || *timeout <= 0 {
		return fmt.Errorf("invalid load configuration")
	}
	identities := *sandboxes * *domains
	clients := make([]dnsv1.DNSServiceClient, *connections)
	for i := range clients {
		connection, err := grpc.NewClient(*target, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			return err
		}
		defer func() {
			if err := connection.Close(); err != nil {
				loadLog.Error("close gRPC connection", "error", err)
			}
		}()
		clients[i] = dnsv1.NewDNSServiceClient(connection)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		_, err = healthv1.NewHealthClient(connection).
			Check(ctx, &healthv1.HealthCheckRequest{}, grpc.WaitForReady(true))
		cancel()
		if err != nil {
			return fmt.Errorf("connect to DNS server: %w", err)
		}
	}
	queries := make([]*dnsv1.ResolveRequest, identities)
	for i := range queries {
		host := *hostname
		if host == "" {
			host = fmt.Sprintf("host-%d.bench.test", i / *sandboxes)
		}
		queries[i] = &dnsv1.ResolveRequest{
			Sandbox:  &dnsv1.SandboxIdentity{TenantId: "benchmark", Uid: fmt.Sprintf("kruise:%d", i%*sandboxes)},
			Hostname: host,
			Family:   dnsv1.AddressFamily(*family),
		}
	}
	operation := func(ctx context.Context, identity int) error {
		ctx, cancel := context.WithTimeout(ctx, *timeout)
		defer cancel()
		answer, err := clients[identity%len(clients)].Resolve(ctx, queries[identity])
		if err != nil {
			return err
		}
		return validateAnswer(answer, *expected)
	}
	if *warmup {
		result, err := load.Run(context.Background(), load.Config{
			Requests:    identities,
			Identities:  identities,
			Concurrency: *concurrency,
			Duration:    *duration,
		}, operation)
		if err != nil {
			return fmt.Errorf("warmup failed: %w", err)
		}
		if result.Errors > 0 {
			return fmt.Errorf("warmup failed: errors=%d, first=%s", result.Errors, result.FirstError)
		}
	}
	result, runErr := load.Run(context.Background(), load.Config{
		Requests:    *requests,
		Identities:  identities,
		Concurrency: *concurrency,
		Rate:        *rate,
		Duration:    *duration,
	}, operation)
	if err := json.NewEncoder(os.Stdout).Encode(struct {
		Target      string      `json:"target"`
		Sandboxes   int         `json:"sandboxes"`
		Domains     int         `json:"domains"`
		Connections int         `json:"connections"`
		Warmup      bool        `json:"warmup"`
		Result      load.Result `json:"result"`
	}{*target, *sandboxes, *domains, *connections, *warmup, result}); err != nil {
		return err
	}
	if runErr != nil {
		return runErr
	}
	if result.Errors > 0 {
		return fmt.Errorf("%d RPC failures: %s", result.Errors, result.FirstError)
	}
	return nil
}

func validateAnswer(answer *dnsv1.ResolveResponse, expected string) error {
	if len(answer.Addresses) == 0 || answer.GetExpiresAt() == nil || answer.GetError() != nil {
		return fmt.Errorf("unexpected DNS answer: %v", answer)
	}
	if expected != "" && !slices.Contains(answer.Addresses, expected) {
		return fmt.Errorf("answer %v does not include %s", answer.Addresses, expected)
	}
	return nil
}
