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

package admin

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMountedPasswordLogin(t *testing.T) {
	password := filepath.Join(t.TempDir(), "password")
	app := &Server{contextName: "in-cluster", namespace: "demo"}
	if _, err := app.PasswordHandler(password); err == nil {
		t.Fatal("started without the mounted Secret")
	}
	writePassword := func(value string) {
		t.Helper()
		if err := os.WriteFile(password+".next", []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(password+".next", password); err != nil {
			t.Fatal(err)
		}
	}
	writePassword("\n")
	if _, err := app.PasswordHandler(password); err == nil {
		t.Fatal("accepted an empty password")
	}
	writePassword("first pass\n")
	handler, err := app.PasswordHandler(password)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "http://agentio-admin:8080"+path, strings.NewReader(body))
		r.Header.Set("X-Forwarded-Proto", "https")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	for _, path := range []string{
		"/api/session", "/api/schema/securityprofiles", "/api/diagnosis", "/api/config", "/api/metrics", "/api/logs",
		"/api/analyze?namespace=demo", "/api/readiness",
		"/api/resources/workloads?namespace=demo", "/api/resources/sandboxes/demo?namespace=demo",
	} {
		if got := request("GET", path, "", nil).Code; got != 401 {
			t.Fatalf("anonymous %s = %d", path, got)
		}
	}
	if got := request("POST", "/api/drafts/securityprofiles/save", "{}", nil).Code; got != 401 {
		t.Fatalf("anonymous write = %d", got)
	}
	for _, body := range []string{`{"username":"other","password":"first pass"}`, `{"username":"admin","password":"wrong"}`} {
		if w := request("POST", "/api/login", body, nil); w.Code != 401 || len(w.Result().Cookies()) != 0 {
			t.Fatalf("invalid login issued a session: %v", w.Code)
		}
	}
	signIn := func(value string) *http.Cookie {
		t.Helper()
		w := request("POST", "/api/login", `{"username":"admin","password":"`+value+`"}`, nil)
		cookies := w.Result().Cookies()
		if w.Code != 204 || len(cookies) != 1 {
			t.Fatalf("login = %d, cookies = %d", w.Code, len(cookies))
		}
		c := cookies[0]
		if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.MaxAge <= 0 || c.Path != "/api" {
			t.Fatal("session cookie is missing scope or expiry")
		}
		return c
	}
	first := signIn("first pass")
	if w := request(
		"GET",
		"/api/session",
		"",
		first,
	); w.Code != 200 ||
		!strings.Contains(w.Body.String(), `"user":"admin"`) {
		t.Fatalf("authenticated session = %d %s", w.Code, w.Body.String())
	}
	writePassword("second pass")
	if w := request("GET", "/api/session", "", first); w.Code != 401 {
		t.Fatal("rotation retained the old session")
	}
	if w := request("POST", "/api/login", `{"username":"admin","password":"first pass"}`, nil); w.Code != 401 {
		t.Fatal("rotation retained the old password")
	}
	current := signIn("second pass")
	other := signIn("second pass")
	r := httptest.NewRequest("POST", "http://agentio-admin:8080/api/logout", nil)
	r.AddCookie(current)
	r.Header.Set("Origin", "https://other.example")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("cross-origin logout accepted")
	}
	logout := request("POST", "/api/logout", "", current)
	if logout.Code != 204 || logout.Result().Cookies()[0].MaxAge >= 0 ||
		request("GET", "/api/session", "", current).Code != 401 {
		t.Fatal("logged-out cookie still grants access")
	}
	if w := request("GET", "/api/session", "", other); w.Code != 200 {
		t.Fatal("another browser session was logged out")
	}
}

func TestExpiredAdminSession(t *testing.T) {
	file := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(file, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	a := &passwordLogin{
		file:     file,
		password: []byte("test"),
		sessions: map[string]time.Time{"old": time.Now().Add(-time.Minute)},
	}
	r := httptest.NewRequest("GET", "/api/session", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: "old"})
	w := httptest.NewRecorder()
	a.require(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("expired session reached API") })).
		ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("expired session = %d", w.Code)
	}
}
