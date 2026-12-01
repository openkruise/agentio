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

// Package aliyun re-signs intercepted Aliyun-SDK egress requests with
// credentials the sandbox is entitled to. It plugs into the tokentransform
// filter through the signer registry (registered by init) and is paired
// with the credential-provider client wired in pkg/wiring.
package aliyun

import (
	"context"
	"fmt"
	"maps"
	"strings"

	log "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/tokentransform"
	"github.com/openkruise/agentio/extensions/epe/pkg/filters/tokentransform/signers/aliyun/sign"
	"github.com/openkruise/agentio/extensions/epe/pkg/inputs"
	"github.com/openkruise/agentio/extensions/epe/pkg/logging"
)

func init() { tokentransform.RegisterSigner(tokentransform.TypeAliyunSTS, New()) }

// Signer detects the Aliyun signature scheme on the intercepted request
// and recomputes it with the fetched triplet.
type Signer struct {
	resigner *sign.Signer
}

// New returns the Aliyun re-signing signer.
func New() *Signer { return &Signer{resigner: sign.New()} }

// Kind declares that this signer needs the AK/SK/security-token triplet.
func (s *Signer) Kind() tokentransform.CredentialKind { return tokentransform.CredentialKindSTS }

// WantsBody is the pre-claim probe: an undetectable scheme makes the
// request ineligible (resolved through FailStrategy by the filter); a
// body-consuming scheme (V1-RPC POST) defers signing to the body phase.
func (s *Signer) WantsBody(st *filter.Stream) (bool, error) {
	req, err := requestToSign(st)
	if err != nil {
		return false, err
	}
	return sign.NeedsBody(req.version, req.Method, req.Headers), nil
}

// Sign re-detects the scheme (the body may have arrived since the
// headers phase) and re-signs the request.
func (s *Signer) Sign(
	ctx context.Context,
	st *filter.Stream,
	body []byte,
	_ *inputs.Scope,
	cred tokentransform.Credential,
	_ any,
) ([]filter.Mutation, error) {
	req, err := requestToSign(st)
	if err != nil {
		return nil, err
	}
	if sign.NeedsBody(req.version, req.Method, req.Headers) {
		if len(body) == 0 {
			return nil, fmt.Errorf("aliyunsts: V1-RPC POST requires request body, but body was not delivered")
		}
		req.Body = body
	}
	res, err := s.resigner.Resign(req.version, req.RequestSnapshot, sign.Triplet{
		AccessKeyID:     cred.AccessKeyID,
		AccessKeySecret: cred.AccessKeySecret,
		SecurityToken:   cred.SecurityToken,
	})
	if err != nil {
		return nil, fmt.Errorf("aliyunsts: resign: %w", err)
	}
	if req.version == sign.SignatureSLSV1 {
		res.SetHeaders = append(res.SetHeaders, req.singleValueHeaders...)
		log.FromContext(ctx).V(logging.DEBUG).Info("SLS V1 request re-signed")
	}
	return buildMutations(res), nil
}

type signingRequest struct {
	*sign.RequestSnapshot
	version            sign.SignatureVersion
	singleValueHeaders []sign.HeaderKV
}

func requestToSign(st *filter.Stream) (signingRequest, error) {
	snap := snapshotFromStream(st)
	req := signingRequest{RequestSnapshot: snap, version: sign.Detect(snap)}
	if req.version == sign.SignatureUnknown {
		return req, fmt.Errorf("aliyunsts: cannot detect Aliyun signature version on this request")
	}
	if req.version != sign.SignatureSLSV1 || st.PendingRequestHeaders == nil {
		return req, nil
	}

	ops := st.PendingRequestHeaders()
	if len(ops) == 0 {
		return req, nil
	}
	target := filter.RequestAfterMutations(st.Request, ops)
	snap.Host, snap.Method = target.Host, target.Method
	snap.Headers = maps.Clone(target.Headers)
	for _, op := range ops {
		name := strings.ToLower(op.Name)
		if op.Kind == filter.HeaderRemove {
			delete(snap.Headers, name)
			continue
		}
		prior, exists := snap.Headers[name]
		if op.Kind == filter.HeaderAdd && exists && sign.SLSV1UsesRequestHeader(name) {
			// A LOG signing field has one value. Emit an explicit set so every
			// transport sends the value we sign, even when a callout repeats it.
			if prior != op.Value {
				return req, fmt.Errorf("aliyunsts: conflicting values for SLS V1 signing header %q", name)
			}
			req.singleValueHeaders = append(req.singleValueHeaders, sign.HeaderKV{Name: name, Value: prior})
		}
		snap.Headers[name] = op.Value
		if name == ":path" {
			snap.Path, snap.RawQuery, _ = strings.Cut(op.Value, "?")
		}
	}
	// A policy rewrite must still target an SLS endpoint before credentials are fetched.
	if sign.Detect(snap) != req.version {
		return req, fmt.Errorf("aliyunsts: rewritten request does not use SLS V1 on an SLS endpoint")
	}
	return req, nil
}

func snapshotFromStream(st *filter.Stream) *sign.RequestSnapshot {
	return &sign.RequestSnapshot{
		Method: st.Request.Method,
		Host:   st.Request.Host,
		Path:   st.Request.Path,
		// The wire query, verbatim. Re-encoding st.Request.Query here would
		// drop whatever url.ParseQuery rejected (';' separators, invalid
		// escapes) and normalize percent-encoding, so the signature would
		// cover a different query than the one Envoy forwards — and OSS V4
		// signs the query it received byte for byte.
		RawQuery: st.Request.RawQuery,
		Headers:  st.Request.Headers, // already lower-cased per attributes.parseHTTPRequest
	}
}

// buildMutations converts a resign result into plain mutations. A :path
// rewrite updates the signature while preserving the selected route.
func buildMutations(res *sign.ResignResult) []filter.Mutation {
	var m filter.Mutation
	for _, h := range res.SetHeaders {
		m.HeaderOps = append(m.HeaderOps, filter.HeaderOp{Kind: filter.HeaderSet, Name: h.Name, Value: h.Value})
	}
	for _, name := range res.RemoveHeaders {
		m.HeaderOps = append(m.HeaderOps, filter.HeaderOp{Kind: filter.HeaderRemove, Name: name})
	}
	muts := []filter.Mutation{m}
	if res.NewPath != nil {
		muts = append(muts, filter.SetPath(*res.NewPath, false))
	}
	return muts
}
