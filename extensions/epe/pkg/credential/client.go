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
// Package credential provides a client for communicating with the
// credential provider API to obtain tokens.
package credential

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	log "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/openkruise/agentio/extensions/epe/pkg/credential/tokencache"
	"github.com/openkruise/agentio/extensions/epe/pkg/logging"
	"github.com/openkruise/agentio/pkg/security/certs"
)

const (
	apiActionGetResourceCredential = "GetResourceCredential"

	credentialTypeAPIKey   = "apiKey"
	credentialTypeStsToken = "stsToken"

	// Default HTTP timeout for credential provider calls.
	defaultHTTPTimeout = 10 * time.Second

	// idleConnTimeout bounds how long an idle connection to the credential
	// provider is kept for reuse. The mTLS material is resolved per handshake,
	// so it only changes what a NEW connection presents; the zero value keeps
	// idle connections indefinitely, which would let a rotated certificate go
	// unused until the provider chose to close the connection.
	idleConnTimeout = 90 * time.Second
)

// STSCredential is a complete STS triplet. GetSTSCredential returns one only
// after verifying all three fields are set.
type STSCredential struct {
	AccessKeyID     string
	AccessKeySecret string
	SecurityToken   string
}

// stsToken is the STS triplet as the provider sends it.
type stsToken struct {
	AccessKeyID     string `json:"accessKeyId"`
	AccessKeySecret string `json:"accessKeySecret"`
	SecurityToken   string `json:"securityToken"`
	Expiration      string `json:"expiration,omitempty"`
}

// credentialResponse is the GetResourceCredential response. Which credential
// field is set depends on the requested credentialType, so this stays internal
// and each Get method returns a narrow validated result instead.
type credentialResponse struct {
	RequestID string    `json:"requestId"`
	ApiKey    string    `json:"apiKey,omitempty"`
	StsToken  *stsToken `json:"stsToken,omitempty"`

	// CacheExpiresInSeconds is the provider's optional cache lifetime in seconds.
	// For STS it additionally caps, but never replaces, the token expiration.
	CacheExpiresInSeconds int64 `json:"cacheExpiresInSeconds,omitempty"`
}

// cacheTTL returns the lifetime the provider declared for this credential, or 0 when
// it declared none.
func (r *credentialResponse) cacheTTL() time.Duration {
	if r.CacheExpiresInSeconds <= 0 {
		return 0
	}
	ttl := time.Duration(r.CacheExpiresInSeconds) * time.Second
	if ttl <= 0 { // overflowed
		return 0
	}
	return ttl
}

// Client is a thread-safe HTTP client for communicating with the
// credential provider.
type Client struct {
	httpClient  *http.Client
	providerURL string
	cache       *tokencache.Cache
	stsCache    *tokencache.STSCache
	oauth2Cache *oauth2Cache

	invalidationWindow time.Duration
	invalidationMaxTTL time.Duration

	// Lock order is refreshMu, then the individual cache's lock. Never held over IO.
	refreshMu sync.Mutex
	refresh   map[string]refreshState
	now       func() time.Time
}

// CloseIdleConnections retires this client's idle pool without interrupting
// active calls. Registries call it after the last pinned exchange releases it.
func (c *Client) CloseIdleConnections() {
	if c.httpClient != nil {
		c.httpClient.CloseIdleConnections()
	}
}

// Option customizes a Client.
type Option func(*Client)

// WithInvalidationCachePolicy sets the post-invalidation
// window and TTL limit (defaults: 30s and 5s). Both must be positive; otherwise
// invalidation still clears caches but subsequent entries use their normal TTL.
func WithInvalidationCachePolicy(window, maxTTL time.Duration) Option {
	return func(c *Client) {
		c.invalidationWindow = window
		c.invalidationMaxTTL = maxTTL
	}
}

// NewClient constructs a provider instance without consulting process
// environment. Its connection pool and caches belong to this configuration version.
func NewClient(
	endpoint string,
	client *http.Client,
	cache *tokencache.Cache,
	sts *tokencache.STSCache,
	opts ...Option,
) *Client {
	c := &Client{
		invalidationWindow: 30 * time.Second,
		invalidationMaxTTL: 5 * time.Second,
		refresh:            make(map[string]refreshState),
		now:                time.Now,
		providerURL:        endpoint,
		httpClient:         client,
		cache:              cache,
		stsCache:           sts,
		oauth2Cache:        newOAuth2Cache(tokencache.DefaultMaxSize),
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// NewHTTPClient constructs the HTTP client used to call the credential
// provider. The client is built once; the certificate and the trust anchors are
// resolved from the Provider on every handshake.
//
// insecureSkipVerify governs only whether the provider's server certificate is
// verified, never whether a client certificate is presented. A provider that
// serves a self-signed certificate *and* requires mTLS is a common combination,
// and dropping the client identity in that mode made it inexpressible: the
// provider answered 403 "extraMetadata requires an mTLS client".
//
// That mode deliberately bypasses certs.ClientTLSConfig, whose stated invariant
// is that callers can never disable verification. Rather than punch a hole in
// that package, the one place with a reason to skip verification assembles its
// own config here and still sources the client identity from the Provider.
func NewHTTPClient(provider certs.Provider, providerURL string, insecureSkipVerify bool) *http.Client {
	logger := log.Log.WithName("credential")
	if provider == nil {
		// No mTLS material configured: present no client identity and verify
		// against the system trust store.
		provider = certs.NoMaterial()
	}

	if insecureSkipVerify {
		logger.Info(
			"credential provider server certificate verification is disabled; the bearer token and returned credentials are exposed to any on-path attacker. A configured client certificate is still presented",
			"envVar",
			"CREDENTIAL_PROVIDER_INSECURE_SKIP_VERIFY",
		)
		return newHTTPClient(&tls.Config{
			MinVersion:           tls.VersionTLS12,
			GetClientCertificate: provider.GetClientCertificate,
			//nolint:gosec // opt-in via CREDENTIAL_PROVIDER_INSECURE_SKIP_VERIFY, warned about above
			InsecureSkipVerify: true,
		})
	}

	host, hostErr := providerHost(providerURL)
	if hostErr != nil {
		// Say why here. The empty server name below makes the verification
		// pipeline fail closed, but on its own that surfaces as an opaque
		// "no identity verification configured" on every single request.
		logger.Error(
			hostErr,
			"cannot determine the credential provider host, so its certificate cannot be verified; every credential lookup will fail",
			"envVar",
			"IDENTITY_PROVIDER_URL",
		)
	}

	cfg, err := certs.ClientTLSConfig(provider, certs.WithServerName(host))
	if err != nil {
		// Unreachable: WithServerName always satisfies the identity requirement
		// ClientTLSConfig enforces. Fail closed rather than fall back to an
		// unverified client.
		logger.Error(
			err,
			"building the credential provider TLS configuration failed; every credential lookup will fail",
		)
		return newHTTPClient(failClosedTLSConfig())
	}
	return newHTTPClient(cfg)
}

// failClosedTLSConfig refuses every peer: verification is on and the trust
// anchor pool is empty, so no certificate can chain to it.
func failClosedTLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: x509.NewCertPool()}
}

// providerHost returns the host whose certificate the credential provider must
// present.
//
// An empty URL yields no host and no error: getCredential rejects an unset
// provider URL before any request, so no handshake is ever attempted. A URL that
// is set but carries no host IS an error — getCredential only checks for
// emptiness, so "provider.example.com:8443/creds" (no scheme) parses cleanly
// into a host-less URL and would otherwise fail every request with no
// indication that the configuration is at fault.
func providerHost(rawURL string) (string, error) {
	if rawURL == "" {
		return "", nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("parsing %q: %w", rawURL, err)
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf(
			"%q has no host; an absolute URL is required, e.g. https://provider.example.com/creds",
			rawURL,
		)
	}
	return u.Hostname(), nil
}

// newHTTPClient wraps a TLS configuration in the HTTP client every source
// funnels through, so the request timeout and the idle connection bound are
// applied in one place.
func newHTTPClient(cfg *tls.Config) *http.Client {
	return &http.Client{
		Timeout: defaultHTTPTimeout,
		Transport: &http.Transport{
			TLSClientConfig: cfg,
			IdleConnTimeout: idleConnTimeout,
		},
	}
}

// credentialRequest is the request body for GetResourceCredential.
type credentialRequest struct {
	ResourceID             string         `json:"resourceId"`
	CredentialProviderName string         `json:"credentialProviderName"`
	CredentialType         string         `json:"credentialType"`
	ExtraMetadata          map[string]any `json:"extraMetadata,omitempty"`
}

// getCredential calls the GetResourceCredential API.
func (c *Client) getCredential(
	ctx context.Context,
	accessToken, sandboxClientID, credentialProviderName, credentialType string,
	extraMetadata map[string]any,
) (*credentialResponse, error) {
	logger := log.FromContext(ctx)

	if c.providerURL == "" {
		return nil, fmt.Errorf("credential provider URL is not configured; set %s", "IDENTITY_PROVIDER_URL")
	}

	reqBody := credentialRequest{
		ResourceID:             sandboxClientID,
		CredentialProviderName: credentialProviderName,
		CredentialType:         credentialType,
		ExtraMetadata:          extraMetadata,
	}

	jsonData, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal credential request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.providerURL, bytes.NewReader(jsonData))
	if err != nil {
		return nil, fmt.Errorf("failed to create credential request: %w", err)
	}

	httpReq.Header.Set("Authorization", "Bearer "+accessToken)
	httpReq.Header.Set("X-Api-Action-Name", apiActionGetResourceCredential)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("failed to send credential request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read credential response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		logger.V(logging.DEFAULT).Info("credential request failed",
			"status", resp.StatusCode,
			"credentialType", credentialType)
		return nil, fmt.Errorf("credential request failed with status %d", resp.StatusCode)
	}

	var credResp credentialResponse
	if err := json.Unmarshal(body, &credResp); err != nil {
		return nil, fmt.Errorf("failed to unmarshal credential response: %w", err)
	}

	return &credResp, nil
}

// GetToken retrieves an API key from the credential provider.
func (c *Client) GetToken(
	ctx context.Context,
	accessToken, sandboxClientID, credentialProviderName string,
) (string, error) {
	return c.GetTokenWithExtraMetadata(ctx, accessToken, sandboxClientID, credentialProviderName, nil)
}

// GetTokenWithExtraMetadata retrieves an API key and sends extraMetadata to
// the credential provider. Metadata participates in the cache key.
func (c *Client) GetTokenWithExtraMetadata(
	ctx context.Context,
	accessToken, sandboxClientID, credentialProviderName string,
	extraMetadata map[string]any,
) (string, error) {
	logger := log.FromContext(ctx)
	key, err := credentialCacheKey(credentialProviderName, sandboxClientID, extraMetadata)
	if err != nil {
		return "", err
	}

	c.refreshMu.Lock()
	if c.cache != nil {
		if token, ok := c.cache.Get(key); ok {
			c.refreshMu.Unlock()
			logger.V(logging.DEBUG).Info("token retrieved from cache",
				"credentialProvider", credentialProviderName)
			return token, nil
		}
	}

	generation := c.beginFill(credentialProviderName)
	c.refreshMu.Unlock()
	defer c.finishFill(credentialProviderName)

	credResp, err := c.getCredential(
		ctx,
		accessToken,
		sandboxClientID,
		credentialProviderName,
		credentialTypeAPIKey,
		extraMetadata,
	)
	if err != nil {
		return "", err
	}

	if credResp.ApiKey == "" {
		return "", fmt.Errorf("empty apiKey returned from credential provider")
	}

	c.refreshMu.Lock()
	if c.cache != nil && generation == c.generation(credentialProviderName) {
		c.cache.SetWithTTL(key, credResp.ApiKey, credResp.cacheTTL(), c.maxTTL(credentialProviderName))
	}
	c.refreshMu.Unlock()

	logger.V(logging.DEBUG).Info("token retrieved successfully",
		"credentialProvider", credentialProviderName,
		"cacheExpiresInSeconds", credResp.CacheExpiresInSeconds)

	return credResp.ApiKey, nil
}

// GetSTSCredential retrieves STS credentials (AK/SK/SecurityToken triplet)
// from the credential provider. Results are cached using the token's own
// expiration timestamp when an STS cache is configured.
func (c *Client) GetSTSCredential(
	ctx context.Context,
	accessToken, sandboxClientID, credentialProviderName string,
) (STSCredential, error) {
	return c.GetSTSCredentialWithExtraMetadata(ctx, accessToken, sandboxClientID, credentialProviderName, nil)
}

// GetSTSCredentialWithExtraMetadata retrieves STS credentials and sends
// extraMetadata to the credential provider. Metadata participates in the
// cache key.
func (c *Client) GetSTSCredentialWithExtraMetadata(
	ctx context.Context,
	accessToken, sandboxClientID, credentialProviderName string,
	extraMetadata map[string]any,
) (STSCredential, error) {
	logger := log.FromContext(ctx)
	key, err := credentialCacheKey(credentialProviderName, sandboxClientID, extraMetadata)
	if err != nil {
		return STSCredential{}, err
	}

	c.refreshMu.Lock()
	if c.stsCache != nil {
		if entry, ok := c.stsCache.Get(key); ok {
			c.refreshMu.Unlock()
			logger.V(logging.DEBUG).Info("STS credential retrieved from cache",
				"credentialProvider", credentialProviderName)
			return STSCredential{
				AccessKeyID:     entry.AccessKeyID,
				AccessKeySecret: entry.AccessKeySecret,
				SecurityToken:   entry.SecurityToken,
			}, nil
		}
	}

	generation := c.beginFill(credentialProviderName)
	c.refreshMu.Unlock()
	defer c.finishFill(credentialProviderName)

	credResp, err := c.getCredential(
		ctx,
		accessToken,
		sandboxClientID,
		credentialProviderName,
		credentialTypeStsToken,
		extraMetadata,
	)
	if err != nil {
		return STSCredential{}, err
	}

	tok := credResp.StsToken
	if tok == nil || tok.AccessKeyID == "" || tok.AccessKeySecret == "" || tok.SecurityToken == "" {
		return STSCredential{}, fmt.Errorf("incomplete STS credential from credential provider")
	}
	cred := STSCredential{
		AccessKeyID:     tok.AccessKeyID,
		AccessKeySecret: tok.AccessKeySecret,
		SecurityToken:   tok.SecurityToken,
	}

	c.refreshMu.Lock()
	if c.stsCache != nil && generation == c.generation(credentialProviderName) && tok.Expiration != "" {
		if exp, parseErr := time.Parse(time.RFC3339, tok.Expiration); parseErr == nil {
			maxTTL := c.maxTTL(credentialProviderName)
			if providerTTL := credResp.cacheTTL(); providerTTL > 0 && (maxTTL == 0 || providerTTL < maxTTL) {
				maxTTL = providerTTL
			}
			c.stsCache.SetWithExpiration(key, tokencache.STSCacheEntry{
				AccessKeyID:     cred.AccessKeyID,
				AccessKeySecret: cred.AccessKeySecret,
				SecurityToken:   cred.SecurityToken,
			}, exp, maxTTL)
		} else {
			logger.V(logging.DEFAULT).Info("skipping STS token cache: unparsable expiration",
				"error", parseErr, "credentialProvider", credentialProviderName, "expiration", tok.Expiration)
		}
	}

	c.refreshMu.Unlock()

	logger.V(logging.DEBUG).Info("STS credential retrieved successfully",
		"credentialProvider", credentialProviderName)

	return cred, nil
}

func credentialCacheKey(providerName, resourceID string, extraMetadata map[string]any) (tokencache.Key, error) {
	key := tokencache.Key{ProviderName: providerName, ResourceID: resourceID}
	if len(extraMetadata) == 0 {
		return key, nil
	}
	canonical, err := json.Marshal(extraMetadata)
	if err != nil {
		return key, fmt.Errorf("failed to marshal credential extraMetadata for cache key: %w", err)
	}
	sum := sha256.Sum256(canonical)
	key.MetadataHash = fmt.Sprintf("%x", sum)
	return key, nil
}
