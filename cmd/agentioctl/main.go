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
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"time"

	"k8s.io/client-go/tools/clientcmd"

	"github.com/openkruise/agentio/pkg/admin"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "admin" {
		fmt.Fprintln(os.Stderr, "Usage: agentioctl admin [flags]")
		os.Exit(2)
	}
	if err := run(os.Args[2:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("agentioctl admin", flag.ContinueOnError)
	observation := admin.ObservationOptions{PortForward: true}
	observation.BindFlags(flags)
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	var overrides clientcmd.ConfigOverrides
	flags.StringVar(&rules.ExplicitPath, "kubeconfig", "", "Path to a kubeconfig")
	flags.StringVar(&overrides.CurrentContext, "context", "", "Kubernetes context")
	flags.StringVar(&overrides.Context.Namespace, "namespace", "", "Initial namespace")
	system := flags.String("system-namespace", "agentio-system", "Namespace containing agentiod")
	address := flags.String(
		"agentiod-url",
		"",
		"Existing loopback agentiod monitoring URL (default: automatic Pod port-forward)",
	)
	port := flags.Int("port", 18765, "Local UI port (0 selects a free port)")
	open := flags.Bool("open", true, "Open the workbench in the default browser")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments %v", flags.Args())
	}
	loader := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &overrides)
	raw, err := loader.RawConfig()
	if err != nil {
		return err
	}
	cfg, err := loader.ClientConfig()
	if err != nil {
		return err
	}
	namespace, _, err := loader.Namespace()
	if err != nil {
		return err
	}
	current := overrides.CurrentContext
	if current == "" {
		current = raw.CurrentContext
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	connection, err := admin.DiagnosticConnection(ctx, cfg, *system, *address)
	if err != nil {
		return err
	}
	app, err := admin.NewServer(ctx, cfg, current, namespace, *system, connection, nil)
	if err != nil {
		return err
	}
	if err := app.ConfigureObservation(cfg, observation); err != nil {
		return err
	}
	l, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		return err
	}
	url := "http://" + l.Addr().String() + "/"
	if _, err := fmt.Fprintln(os.Stdout, url); err != nil {
		return errors.Join(err, l.Close())
	}
	server := &http.Server{Handler: app.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go closeOnCancel(ctx, server)
	if *open {
		go openBrowser(url)
	}
	if err := server.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func closeOnCancel(ctx context.Context, server *http.Server) {
	<-ctx.Done()
	if err := server.Close(); err != nil {
		slog.ErrorContext(ctx, "close workbench HTTP server", "error", err)
	}
}

func openBrowser(url string) {
	var command *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		command = exec.Command("open", url)
	case "windows":
		command = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		command = exec.Command("xdg-open", url)
	}
	if err := command.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "Open the URL above in a browser:", err)
	}
}
