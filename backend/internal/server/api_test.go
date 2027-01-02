package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/GhostYT23/Sentinel/backend/gen/v1"
	"github.com/GhostYT23/Sentinel/backend/internal/monitor"
)

func testState(t *testing.T) *monitor.State {
	t.Helper()
	state, err := monitor.Open(t.Context(), nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

// captureLogs redirects structured logs for one test. Not for parallel tests.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var out bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&out, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &out
}

func telemetry(id string) *v1.Batch {
	return &v1.Batch{Agent: "node", Host: "db", Events: []*v1.Event{{Id: id, SchemaVersion: 1, Type: "connect", TimestampMs: time.Now().UnixMilli(), Pid: 121, Process: "worker", Protocol: "tcp", Dst: "203.0.113.42", Dport: 443}}}
}

func TestSessionsAndAdministration(t *testing.T) {
	s := testState(t)
	h := Dashboard(s, false, "manage", "observe", nil)
	call := func(method, path, data string, c *http.Cookie, code int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "https://localhost/api/"+path, strings.NewReader(data))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://localhost")
		if c != nil {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != code {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Content-Security-Policy") == "" {
			t.Fatal("missing CSP")
		}
		return rec
	}
	call("GET", "events", "", nil, 401)
	call("POST", "session", `{"token":"wrong"}`, nil, 401)
	call("POST", "session", `{"token":"observe","role":"admin"}`, nil, 400)
	call("POST", "session", `{"token":"`+strings.Repeat("x", 17000)+`"}`, nil, 413)
	login := func(token string) *http.Cookie {
		r := call("POST", "session", fmt.Sprintf(`{"token":%q}`, token), nil, 200)
		c := r.Result().Cookies()[0]
		if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.MaxAge != 3600 || strings.Contains(r.Body.String(), token) {
			t.Fatal("unsafe login")
		}
		return c
	}
	viewer, admin := login("observe"), login("manage")
	call("GET", "agents", "", viewer, 200)
	call("GET", "events?outcome=failed", "", viewer, 400)
	call("PUT", "rules/x", "{}", viewer, 403)
	call("POST", "detections/x/ack", "{}", viewer, 403)
	req := httptest.NewRequest(http.MethodDelete, "https://localhost/api/session", nil)
	req.AddCookie(admin)
	req.Header.Set("Origin", "https://foreign.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("cross-origin write status %d", rec.Code)
	}
	batch := telemetry("one")
	if n, err := s.Publish(t.Context(), batch, time.Now()); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if n, err := s.Publish(t.Context(), batch, time.Now()); n != 0 || err != nil {
		t.Fatal(n, err)
	}
	var alerts monitor.Page[monitor.Detection]
	if err := json.Unmarshal(call("GET", "detections?severity=high&status=open", "", viewer, 200).Body.Bytes(), &alerts); err != nil || alerts.Total != 1 {
		t.Fatal(alerts, err)
	}
	d := alerts.Items[0]
	ack := "detections/" + d.ID + "/ack"
	call("POST", ack, "{}", viewer, 403)
	call("POST", ack, "{}", admin, 200)
	if !strings.Contains(call("GET", "detections?status=acknowledged", "", viewer, 200).Body.String(), d.ID) {
		t.Fatal("missing acknowledgement")
	}
	rule := d.Rule
	rule.Enabled = false
	body, _ := json.Marshal(rule)
	call("PUT", "rules/"+rule.ID, string(body), admin, 200)
	call("PUT", "rules/"+rule.ID, string(body), admin, 409)
	rule.Version = 0
	body, _ = json.Marshal(rule)
	if r := call("PUT", "rules/"+rule.ID, string(body), admin, 409); !strings.Contains(r.Body.String(), "already uses this ID") {
		t.Fatal("duplicate rule ID:", r.Body)
	}
	rule.ID, rule.Kind, rule.Value = "range", "destination", "203.0.113.0/24"
	body, _ = json.Marshal(rule)
	if r := call("PUT", "rules/range", string(body), admin, 400); !strings.Contains(r.Body.String(), "single IPv4 or IPv6 address") {
		t.Fatal("unclear rule error:", r.Body)
	}
	if _, err := s.Publish(t.Context(), telemetry("two"), time.Now()); err != nil {
		t.Fatal(err)
	}
	r := call("GET", "detections?status=open", "", viewer, 200)
	if !bytes.Contains(r.Body.Bytes(), []byte(`"total":0`)) {
		t.Fatal("disabled policy fired")
	}
	call("DELETE", "session", "", admin, 204)
	call("GET", "events", "", admin, 401)
}

func TestRejectedLoginIsLoggedWithoutToken(t *testing.T) {
	logs := captureLogs(t)
	h := Dashboard(testState(t), false, "manage", "observe", nil)
	req := httptest.NewRequest("POST", "https://localhost/api/session", strings.NewReader(`{"token":"guessed-secret"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "192.0.2.7:41000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("status %d", rec.Code)
	}
	line := logs.String()
	if strings.Count(line, "login rejected") != 1 || !strings.Contains(line, `"remote":"192.0.2.7"`) {
		t.Fatalf("missing rejection record: %q", line)
	}
	if strings.Contains(line, "guessed-secret") {
		t.Fatal("token reached the log")
	}
}

func TestQueryValidationAndPagination(t *testing.T) {
	s := testState(t)
	h := Dashboard(s, true, "", "", nil)
	for _, id := range []string{"a", "b", "c"} {
		b := telemetry(id)
		b.Events[0].Process = "<script>"
		if _, err := s.Publish(t.Context(), b, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	get := func(q string, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest("GET", "/api/events?"+q, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s: %d", q, w.Code)
		}
		return w
	}
	for _, bad := range []string{"limit=0", "limit=501", "sort=bad", "since=9&until=4", "pid=-1", "unknown=1", "offset=2&offset=0", "type=bork", "severity=huge", "q=%00"} {
		get(bad, 400)
	}
	r := get("q=SCRIPT&host=db&pid=121&type=connect&limit=1&offset=1&sort=asc", 200)
	var ev monitor.Page[monitor.Event]
	if err := json.Unmarshal(r.Body.Bytes(), &ev); err != nil || len(ev.Items) != 1 || ev.Items[0].ID != "b" || ev.Total != 3 || strings.Contains(r.Body.String(), "<script>") {
		t.Fatal(ev, err)
	}
	if !strings.Contains(get("host=other", 200).Body.String(), `"items":[]`) {
		t.Fatal("no matches must be empty array")
	}
}

func TestOutcomeFilter(t *testing.T) {
	s := testState(t)
	batch := telemetry("one")
	end := telemetry("end").Events[0]
	end.Type, end.AttemptId, end.State = "outcome", "one", "CLOSE"
	batch.Events = append(batch.Events, end)
	if _, err := s.Publish(t.Context(), batch, time.Now()); err != nil {
		t.Fatal(err)
	}
	h := Dashboard(s, true, "", "", nil)
	for path, want := range map[string]string{
		"events?type=outcome":        `"attempt":"one","outcome":""`,
		"connections":                `"attempt":"","outcome":"closed"`,
		"events?outcome=closed":      `"total":1`,
		"events?outcome=established": `"total":0`,
		"detections":                 `"attempt":"","outcome":"closed"`,
		"metrics":                    `"failed":1`,
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/api/"+path, nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), want) {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
	}
}

func TestRefreshAndConcurrentReads(t *testing.T) {
	s := testState(t)
	h := Dashboard(s, true, "", "", nil)
	web := httptest.NewServer(h)
	defer web.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", web.URL+"/api/stream", nil)
	res, err := web.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var wg sync.WaitGroup
	for i := range 10 {
		wg.Go(func() {
			if _, err := s.Publish(ctx, telemetry(fmt.Sprint(i)), time.Now()); err != nil {
				t.Error(err)
			}
			for _, path := range []string{"events", "connections", "agents", "hosts", "metrics", "processes", "rules", "detections"} {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest("GET", "/api/"+path, nil))
				if w.Code != 200 || !json.Valid(w.Body.Bytes()) {
					t.Errorf("invalid %s response", path)
				}
			}
		})
	}
	wg.Wait()
	lines := bufio.NewScanner(res.Body)
	for lines.Scan() {
		if lines.Text() == "data: refresh" {
			return
		}
	}
	t.Fatalf("no refresh: %v", lines.Err())
}
