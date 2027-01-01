package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/GhostYT23/Sentinel/backend/internal/monitor"
)

// Hold the first two health probes open without opening a socket. Any third
// call that reaches the journal is a violation of the admission budget.
type slowHealth struct {
	monitor.Journal
	entered chan struct{}
	release chan struct{}
}

func (*slowHealth) Load(context.Context) (monitor.Change, error) { return monitor.Change{}, nil }

func (s *slowHealth) Ping(ctx context.Context) error {
	s.entered <- struct{}{}
	select {
	case <-s.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestHealthAdmission(t *testing.T) {
	j := &slowHealth{entered: make(chan struct{}, 2), release: make(chan struct{})}
	state, err := monitor.Open(t.Context(), j, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h := Dashboard(state, false, "admin", "viewer", nil)
	get := func() int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
		return rec.Code
	}
	done := make(chan int, 2)
	for range 2 {
		go func() { done <- get() }()
		select {
		case <-j.entered:
		case <-time.After(time.Second):
			close(j.release)
			t.Fatal("probe did not start")
		}
	}
	// The third probe must be rejected immediately, before performing DB I/O.
	third := make(chan int, 1)
	go func() { third <- get() }()
	select {
	case <-j.entered:
		t.Error("third simultaneous probe reached storage")
	case code := <-third:
		if code != http.StatusServiceUnavailable {
			t.Errorf("overload status %d", code)
		}
	case <-time.After(time.Second):
		t.Error("probe queued instead of failing fast")
	}
	close(j.release)
	for range 2 {
		if code := <-done; code != http.StatusOK {
			t.Errorf("admitted probe status %d", code)
		}
	}
	if code := get(); code != http.StatusOK {
		t.Errorf("capacity not released, status %d", code)
	}
}
