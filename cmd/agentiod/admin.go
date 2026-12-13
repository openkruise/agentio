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
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/transport"

	"github.com/openkruise/agentio/pkg/admin"
)

// runAdmin uses the Pod's Kubernetes identity and a separate audience-bound
// token for agentiod. Browser credentials stay inside the workbench.
func runAdmin(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("agentiod admin", flag.ContinueOnError)
	var observation admin.ObservationOptions
	observation.BindFlags(flags)
	listen := flags.String("listen", ":8080", "HTTP listen address")
	password := flags.String("password-file", "/var/run/agentio-admin/password", "Mounted admin password")
	service := flags.String("agentiod-service", "agentiod", "Agentiod Service in the workbench namespace")
	token := flags.String(
		"agentiod-token-file",
		"/var/run/secrets/agentio/agentio-token",
		"Projected ServiceAccount token for agentiod",
	)
	cluster := flags.String("cluster-name", "in-cluster", "Cluster name shown in the workbench")
	namespace := flags.String("namespace", "default", "Initial namespace")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments %v", flags.Args())
	}
	if problems := validation.IsDNS1123Label(*service); len(problems) != 0 {
		return fmt.Errorf("invalid agentiod Service name: %s", strings.Join(problems, ", "))
	}
	if *token == "" {
		return errors.New("agentiod token file is required")
	}
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return err
	}
	rt, err := transport.NewBearerAuthWithRefreshRoundTripper("", *token, http.DefaultTransport)
	if err != nil {
		return fmt.Errorf("load agentiod token: %w", err)
	}
	base := "http://" + *service + ":15014"
	system, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
	if err != nil {
		return fmt.Errorf("read control-plane namespace: %w", err)
	}
	app, err := admin.NewServer(
		ctx,
		cfg,
		*cluster,
		*namespace,
		strings.TrimSpace(string(system)),
		func(context.Context) (string, error) { return base, nil },
		rt,
	)
	if err != nil {
		return err
	}
	if err := app.ConfigureObservation(cfg, observation); err != nil {
		return err
	}
	handler, err := app.PasswordHandler(*password)
	if err != nil {
		return fmt.Errorf("load admin password: %w", err)
	}
	server := &http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	stop := context.AfterFunc(ctx, func() {
		if err := server.Close(); err != nil {
			slog.ErrorContext(ctx, "close workbench HTTP server", "error", err)
		}
	})
	defer stop()
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
