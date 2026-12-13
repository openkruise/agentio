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
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"time"
)

const (
	adminUser       = "admin"
	sessionCookie   = "agentio_admin_session"
	sessionLifetime = 8 * time.Hour
)

type passwordLogin struct {
	file     string
	mu       sync.Mutex
	password []byte
	sessions map[string]time.Time
}

// The Secret is mounted as a directory. Opening the path picks up kubelet's
// latest projection. The caller holds mu after the handler is published.
func (a *passwordLogin) refresh() error {
	value, err := os.ReadFile(a.file)
	if err != nil {
		return err
	}
	value = bytes.TrimSuffix(bytes.TrimSuffix(value, []byte("\r\n")), []byte("\n"))
	if len(value) == 0 {
		return errors.New("admin password file is empty")
	}
	if !bytes.Equal(a.password, value) {
		a.password = value
		clear(a.sessions)
	}
	return nil
}

func (a *passwordLogin) signIn(w http.ResponseWriter, r *http.Request) {
	var credentials struct {
		Username string
		Password string
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := decode(r, &credentials); err != nil {
		http.Error(w, "invalid login request", http.StatusBadRequest)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.refresh(); err != nil {
		slog.ErrorContext(r.Context(), "read admin password file", "error", err)
		http.Error(w, "login unavailable", http.StatusServiceUnavailable)
		return
	}
	if subtle.ConstantTimeCompare(a.password, []byte(credentials.Password)) != 1 || credentials.Username != adminUser {
		http.Error(w, "invalid username or password", http.StatusUnauthorized)
		return
	}
	now := time.Now()
	for token, expiry := range a.sessions {
		if !now.Before(expiry) {
			delete(a.sessions, token)
		}
	}
	token := rand.Text()
	a.sessions[token] = now.Add(sessionLifetime)
	setSessionCookie(w, r, token, int(sessionLifetime.Seconds()))
	w.WriteHeader(http.StatusNoContent)
}

func (a *passwordLogin) require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookie)
		if err == nil {
			a.mu.Lock()
			err = a.refresh()
			expires := a.sessions[cookie.Value]
			a.mu.Unlock()
			if err != nil {
				slog.ErrorContext(r.Context(), "read admin password file", "error", err)
				http.Error(w, "login unavailable", http.StatusServiceUnavailable)
				return
			}
			if time.Now().Before(expires) {
				next.ServeHTTP(w, r)
				return
			}
		}
		w.Header().Set("WWW-Authenticate", `Session realm="Agentio"`)
		http.Error(w, "sign in required", http.StatusUnauthorized)
	})
}

func (a *passwordLogin) signOut(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		a.mu.Lock()
		delete(a.sessions, cookie.Value)
		a.mu.Unlock()
	}
	setSessionCookie(w, r, "", -1)
	w.WriteHeader(http.StatusNoContent)
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		MaxAge:   maxAge,
		Path:     "/api",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
	})
}
