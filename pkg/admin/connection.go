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

package admin

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"sync"

	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	typedcore "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/portforward"
	"k8s.io/client-go/transport/spdy"
	"k8s.io/streaming/pkg/httpstream"
)

// DiagnosticConnection lazily forwards one ready agentiod Pod for the life of the command.
// An explicit URL can point at an existing loopback forward or a local agentiod.
func DiagnosticConnection(
	lifetime context.Context,
	cfg *rest.Config,
	namespace, address string,
) (func(context.Context) (string, error), error) {
	if address != "" {
		base, err := loopbackOrigin(address)
		if err != nil {
			return nil, err
		}
		return func(context.Context) (string, error) { return base, nil }, nil
	}
	core, err := typedcore.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	var base string
	var done chan struct{}
	return func(ctx context.Context) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if base != "" {
			select {
			case <-done:
				base = ""
			default:
				return base, nil
			}
		}
		pods, err := core.Pods(namespace).
			List(ctx, metav1.ListOptions{LabelSelector: "app=agentiod", FieldSelector: "status.phase=Running"})
		if err != nil {
			return "", err
		}
		i := slices.IndexFunc(pods.Items, readyPod)
		if i < 0 {
			return "", fmt.Errorf("no ready agentiod Pod in %s", namespace)
		}
		base, done, err = forwardPod(ctx, lifetime, cfg, core, namespace, pods.Items[i].Name, 15014)
		return base, err
	}, nil
}

func forwardPod(
	ctx, lifetime context.Context,
	cfg *rest.Config,
	core typedcore.CoreV1Interface,
	namespace, name string,
	port int32,
) (string, chan struct{}, error) {
	target := core.RESTClient().
		Post().
		Resource("pods").
		Namespace(namespace).
		Name(name).
		SubResource("portforward").
		URL()
	ready := make(chan struct{})
	transport, upgrader, err := spdy.RoundTripperFor(cfg)
	if err != nil {
		return "", nil, err
	}
	websocket, err := portforward.NewSPDYOverWebsocketDialerForStreaming(target, cfg)
	if err != nil {
		return "", nil, err
	}
	secondary := spdy.NewDialerForStreaming(upgrader, &http.Client{Transport: transport}, http.MethodPost, target)
	dialer := portforward.NewFallbackDialerForStreaming(websocket, secondary, func(err error) bool {
		return httpstream.IsUpgradeFailure(err) || httpstream.IsHTTPSProxyError(err)
	})
	tunnel, cancel := context.WithCancel(lifetime)
	forward, err := portforward.NewOnAddressesForStreamingWithContext(
		tunnel,
		dialer,
		[]string{"127.0.0.1"},
		[]string{fmt.Sprintf("0:%d", port)},
		ready,
		io.Discard,
		os.Stderr,
	)
	if err != nil {
		cancel()
		return "", nil, err
	}
	stopped := make(chan struct{})
	fail := make(chan error, 1)
	go func() {
		defer close(stopped)
		defer cancel()
		fail <- forward.ForwardPorts()
	}()
	select {
	case <-ctx.Done():
		cancel()
		return "", nil, ctx.Err()
	case err := <-fail:
		if err != nil {
			return "", nil, fmt.Errorf("port-forward %s/%s: %w", namespace, name, err)
		}
		return "", nil, fmt.Errorf("port-forward %s/%s stopped before becoming ready", namespace, name)
	case <-ready:
		ports, err := forward.GetPorts()
		if err != nil {
			cancel()
			return "", nil, err
		}
		return fmt.Sprintf("http://127.0.0.1:%d", ports[0].Local), stopped, nil
	}
}

func loopbackOrigin(address string) (string, error) {
	u, err := url.Parse(address)
	if err != nil {
		return "", err
	}
	ip, err := netip.ParseAddr(u.Hostname())
	local := u.Hostname() == "localhost" || (err == nil && ip.IsLoopback())
	httpScheme := u.Scheme == "http" || u.Scheme == "https"
	root := u.Path == "" || u.Path == "/"
	if !local || !httpScheme || !root || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("--agentiod-url requires a loopback HTTP(S) origin")
	}
	return u.Scheme + "://" + u.Host, nil
}

func readyPod(pod v1.Pod) bool {
	return pod.DeletionTimestamp == nil && slices.ContainsFunc(pod.Status.Conditions, func(c v1.PodCondition) bool {
		return c.Type == v1.PodReady && c.Status == v1.ConditionTrue
	})
}
