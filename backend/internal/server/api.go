package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/GhostYT23/Sentinel/backend/internal/monitor"
)

type api struct {
	state   *monitor.State
	auth    access
	streams chan struct{}
	calls   chan struct{}
	probes  chan struct{}
}

func Dashboard(state *monitor.State, demo bool, admin, viewer string, static fs.FS) http.Handler {
	a := &api{
		state: state,
		auth: access{
			demo: demo, admin: sha256.Sum256([]byte(admin)), viewer: sha256.Sum256([]byte(viewer)),
			sessions: make(map[string]session),
		},
		streams: make(chan struct{}, 64),
		calls:   make(chan struct{}, 16),
		probes:  make(chan struct{}, 2),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/", a.route)
	if static != nil {
		files := http.FileServerFS(static)
		mux.Handle("GET /{$}", files)
		mux.Handle("GET /mark.svg", files)
		mux.HandleFunc("GET /assets/{asset}", func(w http.ResponseWriter, r *http.Request) {
			if i, err := fs.Stat(static, "assets/"+r.PathValue("asset")); err != nil || !i.Mode().IsRegular() {
				http.NotFound(w, r)
				return
			}
			files.ServeHTTP(w, r)
		})
	}
	return secure(mux)
}

func respond(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, code int, message string) {
	respond(w, code, map[string]string{"error": message})
}

func decode(w http.ResponseWriter, r *http.Request, body any) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		fail(w, 415, "expected application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384))
	dec.DisallowUnknownFields()
	err = dec.Decode(body)
	if err == nil {
		err = dec.Decode(new(any))
		if err == io.EOF {
			return true
		}
	}
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		fail(w, 413, "request exceeds 16 KiB")
	} else {
		fail(w, 400, "invalid JSON body")
	}
	return false
}

func (a *api) route(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	login := path == "/api/session" && r.Method == "POST"
	if !a.auth.limit(r, login) {
		fail(w, 429, "rate limit exceeded")
		return
	}
	if path == "/api/health" && r.Method == "GET" {
		// Public readiness checks have a separate, small database I/O budget.
		select {
		case a.probes <- struct{}{}:
			defer func() { <-a.probes }()
		default:
			respond(w, http.StatusServiceUnavailable, map[string]bool{"ok": false})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		ok := a.state.Healthy(ctx)
		status := 200
		if !ok {
			status = 503
		}
		respond(w, status, map[string]bool{"ok": ok})
		return
	}
	s := a.auth.current(r, path == "/api/session" && r.Method == "DELETE")
	if path == "/api/session" {
		switch r.Method {
		case "GET":
		case "POST":
			var in struct {
				Token string `json:"token"`
			}
			if !decode(w, r, &in) {
				return
			}
			s = a.auth.login(w, in.Token)
			if s.role == "" {
				remote, _, _ := net.SplitHostPort(r.RemoteAddr)
				slog.Warn("login rejected", "remote", remote)
				fail(w, 401, "invalid token or session limit reached")
				return
			}
			slog.Info("login", "actor", s.auditID, "role", s.role)
		case "DELETE":
			setCookie(w, "", -1)
			w.WriteHeader(204)
			return
		default:
			fail(w, 405, "method not allowed")
			return
		}
		respond(w, 200, map[string]any{"demo": a.auth.demo, "role": s.role})
		return
	}
	if s.role == "anonymous" {
		fail(w, 401, "sign in required")
		return
	}
	if path == "/api/stream" && r.Method == "GET" {
		a.stream(w, r)
		return
	}
	select {
	case a.calls <- struct{}{}:
		defer func() { <-a.calls }()
	default:
		fail(w, 429, "busy")
		return
	}
	if r.Method != "GET" {
		if s.role != "admin" {
			fail(w, 403, "admin role required")
			return
		}
		a.write(w, r, s)
		return
	}
	now := time.Now()
	q, ok := parse(r.URL.RawQuery, now)
	if !ok {
		fail(w, 400, "invalid query parameter or time range")
		return
	}
	switch path {
	case "/api/metrics":
		respond(w, 200, a.state.Metrics(q, now))
	case "/api/events", "/api/processes", "/api/detections", "/api/connections", "/api/hosts", "/api/agents", "/api/rules":
		respond(w, 200, a.state.List(path[len("/api/"):], q, now))
	default:
		fail(w, 404, "unknown endpoint")
	}
}
func (a *api) write(w http.ResponseWriter, r *http.Request, s session) {
	var result any
	var err error
	var id, action string
	switch {
	case r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/api/rules/"):
		action = "save-rule"
		id = strings.TrimPrefix(r.URL.Path, "/api/rules/")
		var rule monitor.Rule
		if !decode(w, r, &rule) {
			return
		}
		if id != rule.ID {
			fail(w, 400, "rule ID mismatch")
			return
		}
		result, err = a.state.Save(r.Context(), rule)
	case r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/api/detections/") && strings.HasSuffix(r.URL.Path, "/ack"):
		action = "acknowledge"
		id = strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/detections/"), "/ack")
		body := new(struct{})
		if !decode(w, r, &body) {
			return
		}
		if body == nil || !monitor.ID.MatchString(id) {
			fail(w, 400, "invalid acknowledgment")
			return
		}
		result, err = a.state.Acknowledge(r.Context(), id)
	default:
		fail(w, 404, "unknown endpoint")
		return
	}
	if invalid := monitor.RuleError(""); errors.As(err, &invalid) {
		fail(w, 400, invalid.Error())
		return
	}
	switch err {
	case nil:
		slog.Info("administrative change", "actor", s.auditID, "action", action, "id", id)
		respond(w, 200, result)
	case monitor.ErrQuota:
		fail(w, 429, err.Error())
	case monitor.ErrMissing:
		fail(w, 404, err.Error())
	case monitor.ErrConflict, monitor.ErrExists:
		fail(w, 409, err.Error())
	default:
		fail(w, 503, "storage unavailable")
	}
}

func (a *api) stream(w http.ResponseWriter, r *http.Request) {
	select {
	case a.streams <- struct{}{}:
		defer func() { <-a.streams }()
	default:
		fail(w, 429, "stream limit reached")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	ctl := http.NewResponseController(w)
	heartbeat := time.NewTicker(10 * time.Second)
	defer heartbeat.Stop()
	msg := ": ready"
	for {
		change := a.state.Changed()
		_ = ctl.SetWriteDeadline(time.Now().Add(15 * time.Second))
		if _, err := fmt.Fprintf(w, "%s\n\n", msg); err != nil || ctl.Flush() != nil {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-change:
			msg = "data: refresh"
		case <-heartbeat.C:
			msg = ": heartbeat"
		}
		if a.auth.current(r, false).role == "anonymous" {
			return
		}
	}
}
