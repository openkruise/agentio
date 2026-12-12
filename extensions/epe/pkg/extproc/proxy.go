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
package extproc

import (
	"net"
	"net/netip"
	"strconv"

	"google.golang.org/protobuf/types/known/structpb"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
)

const (
	proxyMetadataNamespace = "agentio.proxy"
	proxyAddressField      = "address"
)

// proxyMetadata describes the logical proxy selected by EPE. The gateway resolves its dial address.
func proxyMetadata(selection *filter.ProxySelection) *structpb.Value {
	endpoint := selection.Endpoint
	scheme := "http"
	fields := map[string]*structpb.Value{
		proxyAddressField:  structpb.NewStringValue(net.JoinHostPort(endpoint.Host, strconv.Itoa(int(endpoint.Port)))),
		"origin_authority": structpb.NewStringValue(selection.OriginAuthority),
	}
	if endpoint.RequireTLS {
		scheme = "https"
		fields["server_name"] = structpb.NewStringValue(endpoint.Host)
		if _, err := netip.ParseAddr(endpoint.Host); err != nil {
			fields["sni"] = structpb.NewStringValue(endpoint.Host)
		}
	}
	fields["scheme"] = structpb.NewStringValue(scheme)
	return structpb.NewStructValue(&structpb.Struct{Fields: fields})
}
