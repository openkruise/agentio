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

// Package httpcallout provides a deterministic HTTPCallout protocol test endpoint.
package httpcallout

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	ext "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	envoytype "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/openkruise/agentio/pkg/log"
)

var logger = log.New("httpcallout-test")

// Handler supports /continue, /mutate, /respond, /status, /malformed,
// /oversize, /delay and /reset. Counters exclude health and stats requests.
type Handler struct {
	// Observe receives the original JSON of each accepted event.
	Observe func(*http.Request, json.RawMessage)

	Calls    atomic.Int64
	Active   atomic.Int64
	Canceled atomic.Int64
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.URL.Path == "/stats" {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).
			Encode(map[string]int64{"calls": h.Calls.Load(), "active": h.Active.Load(), "canceled": h.Canceled.Load()}); err != nil {
			logger.Debug("stats response interrupted", "error", err)
		}
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", 405)
		return
	}
	switch r.URL.Path {
	case "/continue", "/mutate", "/respond", "/status", "/malformed", "/oversize", "/delay", "/reset":
	default:
		http.NotFound(w, r)
		return
	}
	delay := time.Duration(0)
	if r.URL.Path == "/delay" {
		var err error
		delay, err = time.ParseDuration(r.URL.Query().Get("duration"))
		if err != nil || delay < 0 || delay > time.Minute {
			http.Error(w, "duration must be 0..1m", 400)
			return
		}
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<20))
	if err != nil {
		http.Error(w, "cannot read event", http.StatusBadRequest)
		return
	}
	var event ext.ProcessingRequest
	if err := protojson.Unmarshal(raw, &event); err != nil {
		http.Error(w, "invalid processing request", http.StatusBadRequest)
		return
	}
	response := reply(&event, r.URL.Path)
	if response == nil {
		http.Error(w, "expected request or response headers or body", http.StatusBadRequest)
		return
	}
	if h.Observe != nil {
		h.Observe(r, raw)
	}
	if err := h.respond(w, r, response, delay); err != nil {
		logger.Debug("callout response interrupted", "error", err)
	}
}

func (h *Handler) respond(
	w http.ResponseWriter,
	r *http.Request,
	response *ext.ProcessingResponse,
	delay time.Duration,
) error {
	h.Calls.Add(1)
	h.Active.Add(1)
	defer h.Active.Add(-1)
	if delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-r.Context().Done():
			h.Canceled.Add(1)
			return nil
		}
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/status":
		http.Error(w, "injected failure", 503)
		return nil
	case "/malformed":
		_, err := io.WriteString(w, `{"request_headers":`)
		return err
	case "/oversize":
		_, err := io.WriteString(w, strings.Repeat(" ", (1<<20)+1))
		return err
	case "/reset":
		if r.ProtoMajor == 2 {
			panic(http.ErrAbortHandler)
		}
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return nil
		}
		return conn.Close()
	}
	raw, err := (protojson.MarshalOptions{UseProtoNames: true}).Marshal(response)
	if err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

func reply(event *ext.ProcessingRequest, path string) *ext.ProcessingResponse {
	var common *ext.CommonResponse
	if path == "/mutate" {
		common = &ext.CommonResponse{}
	}
	var result ext.ProcessingResponse
	switch event.Request.(type) {
	case *ext.ProcessingRequest_RequestHeaders:
		result.Response = &ext.ProcessingResponse_RequestHeaders{RequestHeaders: &ext.HeadersResponse{Response: common}}
	case *ext.ProcessingRequest_ResponseHeaders:
		result.Response = &ext.ProcessingResponse_ResponseHeaders{
			ResponseHeaders: &ext.HeadersResponse{Response: common},
		}
	case *ext.ProcessingRequest_RequestBody:
		result.Response = &ext.ProcessingResponse_RequestBody{RequestBody: &ext.BodyResponse{Response: common}}
	case *ext.ProcessingRequest_ResponseBody:
		result.Response = &ext.ProcessingResponse_ResponseBody{ResponseBody: &ext.BodyResponse{Response: common}}
	default:
		return nil
	}
	switch path {
	case "/respond":
		result.Response = &ext.ProcessingResponse_ImmediateResponse{ImmediateResponse: &ext.ImmediateResponse{
			Status: &envoytype.HttpStatus{Code: envoytype.StatusCode_Forbidden},
			Body:   []byte("blocked by callout"),
		}}
	case "/mutate":
		if event.GetRequestHeaders() != nil || event.GetResponseHeaders() != nil {
			common.HeaderMutation = &ext.HeaderMutation{SetHeaders: []*core.HeaderValueOption{{
				Header:       &core.HeaderValue{Key: "x-callout-verdict", RawValue: []byte("clean")},
				AppendAction: core.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
			}}}
		} else {
			common.BodyMutation = &ext.BodyMutation{
				Mutation: &ext.BodyMutation_Body{Body: []byte("changed by callout")},
			}
		}
	}
	return &result
}
