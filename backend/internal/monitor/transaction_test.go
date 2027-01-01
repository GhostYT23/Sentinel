package monitor

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	v1 "github.com/GhostYT23/Sentinel/backend/gen/v1"
)

type blockedJournal struct{ Journal }

func (blockedJournal) Append(context.Context, Change) error { return errors.New("offline") }

func TestFailedPublishPreservesWindow(t *testing.T) {
	ctx := context.Background()
	s, _ := Open(ctx, nil, time.Hour)
	id := identity{"agent", 123}
	history := make(window, 500, 700)
	for i := range history {
		history[i] = now.UnixMilli() - int64(1000-i)
	}
	s.windows[id] = history
	original := slices.Clone(history)
	b := sample()
	for i := 1; i < 200; i++ {
		b.Events = append(b.Events, &v1.Event{Id: "new-" + strconv.Itoa(i), SchemaVersion: 1, Type: "connect", TimestampMs: now.UnixMilli(), Pid: 123, Process: "worker", Protocol: "tcp", Dst: "192.0.2.1", Dport: 443})
	}
	s.journal = blockedJournal{}
	if _, err := s.Publish(ctx, b, now); err != ErrUnavailable {
		t.Fatal(err)
	}
	if !slices.Equal(s.windows[id], original) || len(s.events.values) != 0 {
		t.Fatal("failed commit modified live state")
	}
	s.journal = nil
	if n, err := s.Publish(ctx, b, now); err != nil || n != 200 {
		t.Fatal(n, err)
	}
	w := s.windows[id]
	if len(w) != 500 || w[0] != original[200] || w[499] != now.UnixMilli() {
		t.Fatal("unexpected committed window")
	}
}
