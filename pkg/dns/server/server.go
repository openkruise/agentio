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

// Package server exposes sandbox-scoped DNS resolution over gRPC.
package server

import (
	"context"
	"errors"
	"net"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	dnsv1 "github.com/openkruise/agentio/api/dns/v1"
	"github.com/openkruise/agentio/pkg/dns"
)

// Server adapts a shared DNS pool to the unary gRPC API.
type Server struct {
	dnsv1.UnimplementedDNSServiceServer
	pool *dns.Pool
}

// New uses the supplied sandbox-scoped pool.
func New(pool *dns.Pool) *Server { return &Server{pool: pool} }

// Resolve validates the RPC boundary and preserves DNS negative-answer semantics.
func (s *Server) Resolve(ctx context.Context, request *dnsv1.ResolveRequest) (*dnsv1.ResolveResponse, error) {
	if request.GetSandbox().GetUid() == "" {
		return nil, status.Error(codes.InvalidArgument, dns.ErrInvalidSandbox.Error())
	}
	if request.GetFamily() < dnsv1.AddressFamily_DUAL_STACK || request.GetFamily() > dnsv1.AddressFamily_IPV6_ONLY {
		return nil, status.Error(codes.InvalidArgument, dns.ErrInvalidFamily.Error())
	}
	sandbox := request.GetSandbox()
	result, err := s.pool.Resolve(ctx, sandbox.GetTenantId(), sandbox.GetUid(),
		request.GetHostname(), dns.Family(request.GetFamily()))
	if err != nil {
		switch {
		case errors.Is(err, dns.ErrInvalidHost), errors.Is(err, dns.ErrInvalidSandbox):
			return nil, status.Error(codes.InvalidArgument, err.Error())
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			return nil, status.FromContextError(err).Err()
		default:
			var networkError net.Error
			if errors.As(err, &networkError) && networkError.Timeout() {
				return nil, status.Error(codes.DeadlineExceeded, err.Error())
			}
			return nil, status.Error(codes.Unavailable, err.Error())
		}
	}
	response := &dnsv1.ResolveResponse{
		Addresses: make([]string, len(result.Addresses)),
		ExpiresAt: timestamppb.New(result.ExpiresAt),
	}
	switch {
	case result.NameError:
		response.Error = &dnsv1.ResolveError{
			Message: "DNS lookup returned NXDOMAIN",
			Code:    dnsv1.ResolveErrorCode_NAME_NOT_FOUND,
		}
	case result.IPv4Error != "":
		response.Error = &dnsv1.ResolveError{
			Family:  dnsv1.AddressFamily_IPV4_ONLY.Enum(),
			Message: result.IPv4Error,
			Code:    dnsv1.ResolveErrorCode_LOOKUP_FAILED,
		}
	case result.IPv6Error != "":
		response.Error = &dnsv1.ResolveError{
			Family:  dnsv1.AddressFamily_IPV6_ONLY.Enum(),
			Message: result.IPv6Error,
			Code:    dnsv1.ResolveErrorCode_LOOKUP_FAILED,
		}
	}
	for i, address := range result.Addresses {
		response.Addresses[i] = address.String()
	}
	return response, nil
}
