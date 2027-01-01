// Package server exposes separate HTTPS dashboard and mTLS ingest listeners.
package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/http"
	"sync"
	"time"
)

const cookie = "__Host-sentinel"

type session struct {
	role    string
	expires time.Time
	auditID string
}
type access struct {
	sync.Mutex
	demo          bool
	admin, viewer [32]byte
	sessions      map[string]session
	calls         map[string]int
	reset         time.Time
}

func (a *access) limit(r *http.Request, login bool) bool {
	a.Lock()
	defer a.Unlock()
	now := time.Now()
	if now.After(a.reset) {
		a.reset = now.Add(time.Minute)
		a.calls = make(map[string]int)
	}
	key, _, _ := net.SplitHostPort(r.RemoteAddr)
	maxCalls := 1200
	if login {
		key = "login:" + key
		maxCalls = 12
	}
	if _, ok := a.calls[key]; !ok && len(a.calls) >= 4096 {
		return false
	}
	a.calls[key]++
	return a.calls[key] <= maxCalls
}
func randomID(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}
func (a *access) login(w http.ResponseWriter, token string) session {
	digest := sha256.Sum256([]byte(token))
	admin := subtle.ConstantTimeCompare(digest[:], a.admin[:])
	viewer := subtle.ConstantTimeCompare(digest[:], a.viewer[:])
	if a.demo || admin+viewer != 1 {
		return session{}
	}
	role := "viewer"
	if admin == 1 {
		role = "admin"
	}
	a.Lock()
	defer a.Unlock()
	now := time.Now()
	for k, v := range a.sessions {
		if !v.expires.After(now) {
			delete(a.sessions, k)
		}
	}
	if len(a.sessions) >= 1024 {
		return session{}
	}
	key := randomID(32)
	s := session{role, now.Add(time.Hour), randomID(8)}
	a.sessions[key] = s
	setCookie(w, key, 3600)
	return s
}
func setCookie(w http.ResponseWriter, key string, age int) {
	http.SetCookie(w, &http.Cookie{Name: cookie, Value: key, Path: "/", MaxAge: age, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}
func (a *access) current(r *http.Request, logout bool) session {
	if a.demo {
		return session{"admin", time.Time{}, "demo"}
	}
	if c, err := r.Cookie(cookie); err == nil {
		a.Lock()
		defer a.Unlock()
		s := a.sessions[c.Value]
		if logout || !s.expires.After(time.Now()) {
			delete(a.sessions, c.Value)
		}
		if s.expires.After(time.Now()) {
			return s
		}
	}
	return session{"anonymous", time.Time{}, ""}
}
func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			origin := r.Header.Get("Origin")
			scheme := "https://"
			if r.TLS == nil {
				scheme = "http://"
			}
			site := r.Header.Get("Sec-Fetch-Site")
			if (origin != "" && origin != scheme+r.Host) || (site != "" && site != "same-origin" && site != "none") {
				fail(w, 403, "cross-origin request denied")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
