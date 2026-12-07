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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPCalloutObservation(t *testing.T) {
	handler := newCalloutFixture()
	const requestBody = `{"request_body":{"body":"b3JpZ2luYWw=","end_of_stream":true}}`
	const responseHeaders = `{"response_headers":{}}`
	postEvent := func(raw string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mutate?case=test", strings.NewReader(raw))
		req.Header.Set("X-Request-ID", "exchange-1")
		reply := httptest.NewRecorder()
		handler.ServeHTTP(reply, req)
		return reply
	}
	response := postEvent(requestBody)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "body_mutation") {
		t.Fatalf("shared handler response: %d %s", response.Code, response.Body)
	}
	request := httptest.NewRequest(http.MethodPost, "/origin/test", strings.NewReader("changed by callout"))
	request.Header.Set("X-Policy", "test-profile")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Body.String() != "12345" || response.Header().Get("X-Origin-Policy") != "test-profile" {
		t.Fatalf("origin response: %s", response.Body)
	}
	response = postEvent(responseHeaders)
	if response.Code != http.StatusOK {
		t.Fatalf("response-phase callout: %d %s", response.Code, response.Body)
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/observations/test", nil))
	var observation calloutObservation
	if err := json.Unmarshal(response.Body.Bytes(), &observation); err != nil {
		t.Fatal(err)
	}
	if observation.RequestID != "exchange-1" || len(observation.Events) != 2 ||
		string(observation.Events[0]) != requestBody || string(observation.Events[1]) != responseHeaders {
		t.Fatalf("observed events: %+v", observation)
	}
	if observation.OriginCalls != 1 || observation.OriginBody != "changed by callout" ||
		observation.OriginHeaders.Get("X-Policy") != "test-profile" {
		t.Fatalf("observed origin: %+v", observation)
	}
}
