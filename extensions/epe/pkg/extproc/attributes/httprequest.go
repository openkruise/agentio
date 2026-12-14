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
package attributes

import (
	"context"

	log "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/openkruise/agentio/extensions/epe/pkg/engine/filter"
	"github.com/openkruise/agentio/extensions/epe/pkg/logging"
	"github.com/openkruise/agentio/pkg/httpreq"
)

func parseHTTPRequest(ctx context.Context, headers httpreq.Headers) httpreq.HTTPRequest {
	info, err := httpreq.Parse(headers)
	if err != nil {
		log.FromContext(ctx).V(logging.DEBUG).Info(
			"failed to parse request query string; using partial result",
			"rawQuery", info.RawQuery, "error", err)
	}
	return info
}

// RequestAfterMutations projects routing-header replacements for final target
// authorization without changing the original request used for rule matching.
func RequestAfterMutations(
	ctx context.Context,
	request httpreq.HTTPRequest,
	ops []filter.HeaderOp,
) httpreq.HTTPRequest {
	return filter.RequestAfterMutations(request, ops)
}
