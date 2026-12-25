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

package proxyinit

import (
	"bytes"
	"context"
	"io"
	"net"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/openkruise/agentio/pkg/proxyinit/config"
)

func TestNetworkFlags(t *testing.T) {
	for _, tt := range []struct {
		name     string
		priority string
		args     []string
		reject   bool
	}{
		{"defaults", "-100", nil, false},
		{"environment", "-101", nil, true},
		{"CLI overrides environment", "-110", []string{"--native-nftables-output-priority=-101", "--reject-non-tcp=false"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("AGENTIO_NATIVE_NFTABLES", "true")
			t.Setenv("AGENTIO_NATIVE_NFTABLES_OUTPUT_PRIORITY", tt.priority)
			t.Setenv("AGENTIO_REJECT_NON_TCP", "false")
			if tt.name != "defaults" {
				t.Setenv("AGENTIO_REJECT_NON_TCP", "true")
			}
			cfg, err := loadConfig(tt.args, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			want := tt.priority
			if len(tt.args) > 0 {
				want = "-101"
			}
			if cfg.NativeNftablesOutputPriority != want || cfg.RejectNonTCP != tt.reject {
				t.Fatalf("priority=%s reject=%v", cfg.NativeNftablesOutputPriority, cfg.RejectNonTCP)
			}
		})
	}
}

func TestPreserveVirtualInterfaceLocalTraffic(t *testing.T) {
	for _, tt := range []struct {
		name       string
		native     bool
		preserve   bool
		interfaces string
		args       []string
		want       string
		wantErr    string
	}{
		{"VM", false, false, "tap0", nil, "tap0", ""},
		{"native without opt-in", true, false, "tap0", nil, "tap0", ""},
		{"Docker bridges", true, true, "docker0,br-+", nil, "docker0,br-+", ""},
		{"routed interfaces", true, true, "tap0,veth1", nil, "tap0,veth1", ""},
		{"CLI overrides environment", true, true, "tap0", []string{"-k", "veth+,tap*"}, "veth+,tap*", ""},
		{"iptables", false, true, "docker0", nil, "", "requires native nftables"},
		{"missing interfaces", true, true, "", nil, "", "requires at least one interface"},
		{"bare wildcard", true, true, "tap0,*", nil, "", "invalid virtual interface"},
		{"bare iptables wildcard", true, true, "+", nil, "", "invalid virtual interface"},
		{"embedded wildcard", true, true, "tap*0", nil, "", "invalid virtual interface"},
		{"invalid name", true, true, "tap 0", nil, "", "invalid virtual interface"},
		{"too long", true, true, "veth123456789012", nil, "", "invalid virtual interface"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("AGENTIO_NATIVE_NFTABLES", strconv.FormatBool(tt.native))
			t.Setenv("AGENTIO_PRESERVE_VIRTUAL_INTERFACE_LOCAL_TRAFFIC", strconv.FormatBool(tt.preserve))
			t.Setenv("AGENTIO_REROUTE_VIRTUAL_INTERFACES", tt.interfaces)
			cfg, err := loadConfig(tt.args, io.Discard)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("want error containing %q, got %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.RerouteVirtualInterfaces != tt.want || cfg.NativeNftables != tt.native ||
				cfg.PreserveVirtualInterfaceLocalTraffic != tt.preserve {
				t.Fatalf("unexpected bridge configuration: %s", cfg)
			}
		})
	}
}

func TestRejectInvalidConfiguration(t *testing.T) {
	for _, args := range [][]string{
		{"-m", "TPROXY"},
		{"--native-nftables", "--native-nftables-output-priority=-200"},
		{"--native-nftables-output-priority=-101"},
		{"--envoy-port=18001"},
		{"--agentio-service-cidr=*"},
		{"--drop-invalid=invalid"},
	} {
		if _, err := loadConfig(args, io.Discard); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}

func TestUpstreamConfigurationCompatibility(t *testing.T) {
	t.Setenv("ENVOY_PORT", "18001")
	t.Setenv("AGENTIO_OUTBOUND_CAPTURE_PORT", "18002")
	t.Setenv("INVALID_DROP", "true")
	for _, args := range [][]string{
		{"--native-nftables", "--force-iptables-binary=legacy"},
		{"--network-namespace=/var/run/netns/workload"},
	} {
		cfg, err := loadConfig(args, io.Discard)
		if err != nil {
			t.Fatalf("upstream-compatible configuration %v failed: %v", args, err)
		}
		if cfg.ProxyPort != "15001" || !cfg.DropInvalid {
			t.Fatalf("upstream environment binding changed: port=%s dropInvalid=%v", cfg.ProxyPort, cfg.DropInvalid)
		}
	}
	t.Setenv("AGENTIO_REJECT_NON_TCP", "invalid")
	cfg, err := loadConfig(nil, io.Discard)
	if err != nil || cfg.RejectNonTCP {
		t.Fatalf("invalid environment value must follow upstream BindEnv: cfg=%v err=%v", cfg, err)
	}
}

func TestEnvironmentMatchesShortFlags(t *testing.T) {
	args := []string{
		"-z", "16006", "-e", "16008", "-u", "1337", "-g", "1338", "-m", "REDIRECT",
		"-b", "8080,9090", "-d", "8081", "-i", "10.0.0.0/8", "-x", "10.1.0.0/16",
		"-q", "443", "-o", "8082", "-c", "eth1", "-k", "tap0",
		"--redirect-dns", "--capture-all-dns", "--dual-stack", "--dry-run",
	}
	want, err := loadConfig(args, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"AGENTIO_INBOUND_CAPTURE_PORT":       "16006",
		"AGENTIO_INBOUND_TUNNEL_PORT":        "16008",
		"AGENTIO_PROXY_UID":                  "1337",
		"AGENTIO_PROXY_GID":                  "1338",
		"AGENTIO_INTERCEPTION_MODE":          "REDIRECT",
		"AGENTIO_INCLUDE_INBOUND_PORTS":      "8080,9090",
		"AGENTIO_EXCLUDE_INBOUND_PORTS":      "8081",
		"AGENTIO_INCLUDE_OUTBOUND_IP_RANGES": "10.0.0.0/8",
		"AGENTIO_EXCLUDE_OUTBOUND_IP_RANGES": "10.1.0.0/16",
		"AGENTIO_INCLUDE_OUTBOUND_PORTS":     "443",
		"AGENTIO_EXCLUDE_OUTBOUND_PORTS":     "8082",
		"AGENTIO_EXCLUDE_INTERFACES":         "eth1",
		"AGENTIO_REROUTE_VIRTUAL_INTERFACES": "tap0",
		"AGENTIO_REDIRECT_DNS":               "true",
		"AGENTIO_CAPTURE_ALL_DNS":            "true",
		"AGENTIO_DUAL_STACK":                 "true",
		"AGENTIO_DRY_RUN":                    "true",
	} {
		t.Setenv(name, value)
	}
	got, err := loadConfig(nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("environment and CLI differ:\nenvironment: %s\nCLI: %s", got, want)
	}
	got, err = loadConfig([]string{"--outbound-capture-port=18001", "--include-inbound-ports=8088"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if got.ProxyPort != "18001" || got.InboundPortsInclude != "8088" {
		t.Fatalf("canonical flags did not override configuration: %s", got)
	}
}

func TestDropInvalidPrecedence(t *testing.T) {
	for _, tt := range []struct {
		name  string
		alias string
		args  []string
		want  bool
	}{
		{"alias overrides environment", "false", nil, false},
		{"CLI overrides alias", "false", []string{"--drop-invalid=true"}, true},
		{"invalid alias preserves environment", "invalid", nil, true},
		{"empty alias preserves environment", "", nil, true},
		{"CLI overrides invalid alias", "invalid", []string{"--drop-invalid=false"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("AGENTIO_DROP_INVALID", "true")
			t.Setenv("INVALID_DROP", tt.alias)
			cfg, err := loadConfig(tt.args, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.DropInvalid != tt.want {
				t.Fatalf("drop-invalid=%v, want %v", cfg.DropInvalid, tt.want)
			}
		})
	}
}

func TestEnvironmentOnlyOptions(t *testing.T) {
	t.Setenv("AGENTIO_PROXY_USER", "root")
	t.Setenv("AGENTIO_INCLUDE_OUTBOUND_OWNER_GROUPS", "1,2")
	t.Setenv("AGENTIO_EXCLUDE_OUTBOUND_OWNER_GROUPS", "3")
	t.Setenv("AGENTIO_OUTBOUND_IPV4_LOOPBACK_CIDR", "127.0.0.0/8")
	cfg, err := loadConfig(nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ProxyUID != "0" || cfg.ProxyGID != "0" || cfg.OwnerGroupsInclude != "1,2" ||
		cfg.OwnerGroupsExclude != "3" || cfg.HostIPv4LoopbackCidr != "127.0.0.0/8" {
		t.Fatalf("environment-only options were not loaded: %s", cfg)
	}
}

func TestDryRunMatchesUpstreamBackends(t *testing.T) {
	local := config.LocalIPAddrs
	t.Cleanup(func() { config.LocalIPAddrs = local })
	config.LocalIPAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("192.0.2.1"), Mask: net.CIDRMask(24, 32)}}, nil
	}
	t.Setenv("PATH", t.TempDir())
	for _, backend := range []string{"--native-nftables=false", "--native-nftables=true"} {
		var logs bytes.Buffer
		err := Command(
			context.Background(),
			[]string{"proxy-init", "--dry-run", backend, "--reject-non-tcp", "-u", "1337", "-i", "*", "-b", "*"},
			io.Discard,
			&logs,
		)
		if backend == "--native-nftables=true" {
			if err == nil || !strings.Contains(err.Error(), "nft binary is missing") {
				t.Fatalf("native nftables must use the real backend even with --dry-run: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if logs.Len() == 0 {
			t.Fatal("dry run did not report rules")
		}
	}
}

func TestCgroupProxyOwners(t *testing.T) {
	for _, tc := range []struct {
		name   string
		uid    string
		gid    string
		args   []string
		envUID string
		envGID string
	}{
		{name: "include only", args: []string{"--include-outbound-cgroups", "classid:1"}},
		{name: "exclude only", args: []string{"--exclude-outbound-cgroups", "path:system"}},
		{name: "UID only", args: []string{"--include-outbound-cgroups", "classid:1", "-u", "1337"}, uid: "1337"},
		{name: "GID only", args: []string{"--exclude-outbound-cgroups", "path:system"}, envGID: "42", gid: "42"},
		{name: "both", args: []string{"--include-outbound-cgroups", "classid:1", "-g", "42"}, envUID: "0", uid: "0", gid: "42"},
		{name: "no cgroups", args: []string{"-u", "1234"}, uid: "1234", gid: "1234"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("AGENTIO_PROXY_UID", tc.envUID)
			t.Setenv("AGENTIO_PROXY_GID", tc.envGID)
			cfg, err := loadConfig(tc.args, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.ProxyUID != tc.uid || cfg.ProxyGID != tc.gid {
				t.Fatalf("proxy UID/GID = %q/%q, want %q/%q", cfg.ProxyUID, cfg.ProxyGID, tc.uid, tc.gid)
			}
		})
	}
}

func TestCgroupFlagsAndEnvironment(t *testing.T) {
	t.Setenv("AGENTIO_INCLUDE_OUTBOUND_CGROUPS", "")
	t.Setenv("AGENTIO_EXCLUDE_OUTBOUND_CGROUPS", "path:/")
	root, err := loadConfig(nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	got, err := root.OutboundCgroups()
	if err != nil || !reflect.DeepEqual(got, config.CgroupFilter{Exclude: []config.CgroupSelector{{Path: "/"}}}) {
		t.Fatalf("root exclusion = %+v, err = %v", got, err)
	}
	if _, err := loadConfig([]string{"--include-outbound-cgroups", "path:app"}, io.Discard); err == nil {
		t.Fatal("accepted a root exemption with an explicit include list")
	}
	t.Setenv("AGENTIO_INCLUDE_OUTBOUND_CGROUPS", "classid:123")
	t.Setenv("AGENTIO_EXCLUDE_OUTBOUND_CGROUPS", "path:pod/system")
	cfg, err := loadConfig([]string{"--include-outbound-cgroups", "path:pod/app,pod/worker"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	filter, err := cfg.OutboundCgroups()
	if err != nil {
		t.Fatal(err)
	}
	want := config.CgroupFilter{
		Include: []config.CgroupSelector{{Path: "pod/app"}, {Path: "pod/worker"}},
		Exclude: []config.CgroupSelector{{Path: "pod/system"}},
	}
	if !reflect.DeepEqual(filter, want) {
		t.Fatalf("got %+v, want %+v", filter, want)
	}
	t.Setenv("AGENTIO_EXCLUDE_OUTBOUND_CGROUPS", "")
	for _, v := range []string{
		"classid:0x100000000", "classid:-1", "classid:1,", "classid:1,classid:2", "classid:1,path:a",
		"path:/", "path:a/../b", "path:a//b", "path:a b", "path:a,", "path:a,path:b", "path:a,classid:2", "unknown:10",
	} {
		t.Setenv("AGENTIO_INCLUDE_OUTBOUND_CGROUPS", v)
		if _, err := loadConfig(nil, io.Discard); err == nil {
			t.Errorf("accepted invalid selector %q", v)
		}
	}
}
