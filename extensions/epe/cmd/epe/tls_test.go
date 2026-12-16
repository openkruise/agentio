// Copyright 2026 The Kruise Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openkruise/agentio/extensions/epe/pkg/certs"
	"github.com/openkruise/agentio/extensions/epe/pkg/certs/certsource"
	"github.com/openkruise/agentio/extensions/epe/pkg/certs/certstest"
)

// writeSelfSignedPEM writes a throwaway self-signed cert/key (and the cert
// again as a CA bundle) into dir and returns the three paths. FromFiles reads
// the files eagerly, so they must exist before buildExtProcTLS runs.
func writeSelfSignedPEM(t *testing.T, dir string) (certPath, keyPath, caPath string) {
	t.Helper()
	certPEM, keyPEM := certstest.SelfSigned(t, 1)

	certPath = filepath.Join(dir, "cert-chain.pem")
	keyPath = filepath.Join(dir, "key.pem")
	caPath = filepath.Join(dir, "root-cert.pem")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("writing cert file: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("writing key file: %v", err)
	}
	if err := os.WriteFile(caPath, certPEM, 0o600); err != nil {
		t.Fatalf("writing CA bundle: %v", err)
	}
	return certPath, keyPath, caPath
}

func TestBuildExtProcTLS(t *testing.T) {
	certPath, keyPath, caPath := writeSelfSignedPEM(t, t.TempDir())
	const gateway = "spiffe://cluster.local/ns/agentio-system/sa/agentio-egress"

	garbageCA := filepath.Join(t.TempDir(), "garbage-ca.pem")
	if err := os.WriteFile(garbageCA, []byte("not a pem"), 0o600); err != nil {
		t.Fatalf("writing garbage CA bundle: %v", err)
	}

	tests := []struct {
		name                    string
		source                  string
		certPath                string
		keyPath                 string
		caPath                  string
		trustedGatewaySPIFFEIDs []string
		expectError             string
		expectSecure            bool
		expectClientCert        bool
	}{
		{
			name:   "all empty means plaintext",
			source: "none",
		},
		{
			name:                    "ca source enables required mTLS",
			source:                  "ca",
			trustedGatewaySPIFFEIDs: []string{gateway},
			expectSecure:            true,
			expectClientCert:        true,
		},
		{
			name:        "ca source requires gateway identities",
			source:      "ca",
			expectError: "mTLS requires --tls-trusted-gateway-spiffe-ids",
		},
		{
			name:                    "invalid gateway rejects the whole list",
			source:                  "ca",
			trustedGatewaySPIFFEIDs: []string{gateway, "invalid"},
			expectError:             "invalid SPIFFE ID",
		},
		{
			name:                    "empty gateway in the list is rejected",
			source:                  "ca",
			trustedGatewaySPIFFEIDs: []string{gateway, ""},
			expectError:             "invalid SPIFFE ID",
		},
		{
			name:                    "plaintext cannot check gateway identities",
			source:                  "none",
			trustedGatewaySPIFFEIDs: []string{gateway},
			expectError:             "--tls-trusted-gateway-spiffe-ids requires mTLS",
		},
		{
			name:                    "server TLS cannot check gateway identities",
			certPath:                certPath,
			keyPath:                 keyPath,
			trustedGatewaySPIFFEIDs: []string{gateway},
			expectError:             "--tls-trusted-gateway-spiffe-ids requires mTLS",
		},
		{
			name:        "file mTLS requires gateway identities",
			certPath:    certPath,
			keyPath:     keyPath,
			caPath:      caPath,
			expectError: "mTLS requires --tls-trusted-gateway-spiffe-ids",
		},
		{
			name:        "cert without key is rejected",
			certPath:    certPath,
			expectError: "must be set together",
		},
		{
			name:        "key without cert is rejected",
			keyPath:     keyPath,
			expectError: "must be set together",
		},
		{
			name:        "ca without cert and key is rejected",
			caPath:      caPath,
			expectError: "must be set together",
		},
		{
			name:        "missing certificate file is rejected",
			certPath:    filepath.Join(t.TempDir(), "missing.pem"),
			keyPath:     keyPath,
			expectError: "no such file",
		},
		{
			// An unreadable bundle now resolves to "use the system trust store"
			// rather than an error, so the startup probe asserts the resulting
			// pool instead of the error. The rejection itself is unchanged.
			name:        "missing CA bundle file is rejected at startup",
			certPath:    certPath,
			keyPath:     keyPath,
			caPath:      filepath.Join(t.TempDir(), "missing-ca.pem"),
			expectError: "no usable CA certificates",
		},
		{
			name:        "unparseable CA bundle is rejected at startup",
			certPath:    certPath,
			keyPath:     keyPath,
			caPath:      garbageCA,
			expectError: "no usable CA certificates",
		},
		{
			name:         "cert and key enable server TLS",
			certPath:     certPath,
			keyPath:      keyPath,
			expectSecure: true,
		},
		{
			name:                    "ca additionally enables required mTLS",
			expectClientCert:        true,
			trustedGatewaySPIFFEIDs: []string{gateway, "spiffe://cluster.local/ns/other/sa/egress"},
			certPath:                certPath,
			keyPath:                 keyPath,
			caPath:                  caPath,
			expectSecure:            true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			source := tc.source
			if source == "" {
				source = "file"
			}
			result, err := buildExtProcTLS(
				extProcTLSOptions{
					TrustedGatewaySPIFFEIDs: strings.Join(tc.trustedGatewaySPIFFEIDs, ","),
					Source:                  source,
					CertPath:                tc.certPath,
					KeyPath:                 tc.keyPath,
					CAPath:                  tc.caPath,
					Workload: certsource.WorkloadOptions{
						Address:   "agentiod.agentio-system.svc:15012",
						TokenPath: filepath.Join(t.TempDir(), "token"),
						RootPath:  caPath,
						SPIFFEID:  "spiffe://cluster.local/ns/agentio-system/sa/agentio-epe",
					},
				},
				t.Context().Done(),
			)
			if tc.expectError != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.expectError)
				}
				if !strings.Contains(err.Error(), tc.expectError) {
					t.Errorf("error %q does not contain %q", err.Error(), tc.expectError)
				}
				return
			}
			if err != nil {
				t.Fatalf("buildExtProcTLS: %v", err)
			}
			if result.Secure != tc.expectSecure {
				t.Errorf("Secure = %v, want %v", result.Secure, tc.expectSecure)
			}
			if !tc.expectSecure {
				if result.Provider != nil {
					t.Errorf("plaintext result must have a nil Provider, got %v", result.Provider)
				}
				return
			}
			if result.Provider == nil {
				t.Fatal("secure result must have a non-nil Provider")
			}
			if result.RequireClientCert != tc.expectClientCert {
				t.Errorf("RequireClientCert = %v, want %v", result.RequireClientCert, tc.expectClientCert)
			}
			if tc.expectClientCert {
				opts := append(result.Options, certs.WithClientAuth(tls.RequireAndVerifyClientCert))
				cfg, err := certs.ServerTLSConfig(result.Provider, opts...)
				if err != nil {
					t.Fatal(err)
				}
				if cfg.VerifyPeerCertificate == nil {
					t.Fatal("mTLS must enforce gateway identities")
				}
				ca := certstest.New(t)
				for i, id := range tc.trustedGatewaySPIFFEIDs {
					_, leaf := ca.Issue(t, certstest.LeafSpec{Serial: int64(i + 1), URIs: []string{id}})
					if err := cfg.VerifyPeerCertificate(nil, [][]*x509.Certificate{{leaf}}); err != nil {
						t.Errorf("gateway %s rejected: %v", id, err)
					}
				}
				_, other := ca.Issue(t, certstest.LeafSpec{
					Serial: 3,
					URIs:   []string{"spiffe://cluster.local/ns/app/sa/default"},
				})
				if err := cfg.VerifyPeerCertificate(nil, [][]*x509.Certificate{{other}}); err == nil {
					t.Error("accepted a non-gateway identity")
				}
			}
			if (result.Workload != nil) != (source == "ca") {
				t.Errorf("certificate renewal runnable present = %v for source %q", result.Workload != nil, source)
			}

		})
	}
}
