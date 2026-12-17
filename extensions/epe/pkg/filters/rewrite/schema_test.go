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

package rewrite

import (
	"encoding/json"
	"testing"
)

func TestParseRejectsInvalidRewrite(t *testing.T) {
	for _, raw := range []string{
		`{}`,
		`{"authority":"","path":{"value":"/mcp"}}`,
		`{"authority":"gateway.example", "sni":"other.example"}`,
		`{"authority":"https://gateway.example"}`,
		`{"authority":"*.example"}`,
		`{"authority":"user@gateway.example"}`,
		`{"authority":"192.0.2.1"}`,
		`{"authority":"[2001:db8::1]:443"}`,
		`{"authority":"gateway.example:"}`,
		`{"authority":"gateway.example:0"}`,
		`{"authority":"gateway.example:65536"}`,
		`{"authority":"gateway.example", "path":{}}`,
		`{"authority":"gateway.example","path":{"value":""}}`,
		`{"path":{"value":"","prefix":{"match":"/","replacement":"/v1/"}}}`,
		`{"path":{"value":"/mcp","prefix":{"match":"/","replacement":"/v1/"}}}`,
		`{"path":{"value":"mcp"}}`,
		`{"path":{"value":"/mcp?key=1"}}`,
		`{"path":{"value":"/mcp#fragment"}}`,
		`{"path":{"value":"/mcp\r\n"}}`,
		`{"path":{"value":"/bad%2"}}`,
		`{"path":{"prefix":{"match":"/"}}}`,
		`{"path":{"prefix":{"replacement":"/"}}}`,
		`{"path":{"prefix":{"match":"/v1?","replacement":"/v2"}}}`,
		`{"path":{"prefix":{"match":"/","replacement":"relative"}}}`,
	} {
		if _, err := parse(json.RawMessage(raw)); err == nil {
			t.Errorf("accepted invalid config %s", raw)
		}
	}
}
