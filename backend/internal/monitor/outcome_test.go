package monitor

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"testing"
	"time"

	v1 "github.com/GhostYT23/Sentinel/backend/gen/v1"
)

// memoryJournal stores serialized changes, so later projection updates cannot reach them.
type memoryJournal struct{ rows [][]byte }

func (j *memoryJournal) Append(_ context.Context, c Change) error {
	raw, err := json.Marshal(c)
	j.rows = append(j.rows, raw)
	return err
}

func (j *memoryJournal) Load(context.Context) (Change, error) {
	var all Change
	for _, raw := range j.rows {
		var c Change
		if err := json.Unmarshal(raw, &c); err != nil {
			return all, err
		}
		all.Events = append(all.Events, c.Events...)
		all.Detections = append(all.Detections, c.Detections...)
	}
	return all, nil
}

func (j *memoryJournal) Ping(context.Context) error { return nil }

func attempt(id string) *v1.Event {
	return &v1.Event{Id: id, SchemaVersion: 1, Type: "connect", TimestampMs: now.UnixMilli(), Pid: 123, Process: "worker", Protocol: "tcp", Dst: "192.0.2.1", Dport: 443, State: "SYN_SENT"}
}

func settlement(id, ref, state string) *v1.Event {
	e := attempt(id)
	e.Type, e.AttemptId, e.State = "outcome", ref, state
	return e
}

func publish(t *testing.T, s *State, agent string, events ...*v1.Event) uint32 {
	t.Helper()
	n, err := s.Publish(t.Context(), &v1.Batch{Agent: agent, Host: "db-" + agent, Events: events}, now)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func window1h() Query {
	return Query{Since: now.Add(-time.Minute).UnixMilli(), Until: now.Add(time.Minute).UnixMilli(), Limit: 500}
}

func outcomeOf(s *State, id string) string {
	return s.events.values["node:"+id].Outcome
}

func TestNormalizeOutcome(t *testing.T) {
	batch := func(e *v1.Event) *v1.Batch { return &v1.Batch{Agent: "node", Host: "db", Events: []*v1.Event{e}} }
	for _, state := range []string{"ESTABLISHED", "CLOSE"} {
		e := settlement("o", "c", state)
		e.Dst = "::ffff:192.0.2.1"
		_, ev, err := normalize(batch(e), now, time.Hour)
		if err != nil || ev[0].Attempt != "c" || ev[0].Outcome != "" || ev[0].Dst != "192.0.2.1" {
			t.Fatal(ev, err)
		}
	}
	for name, change := range map[string]func(*v1.Event){
		"missing attempt": func(e *v1.Event) { e.AttemptId = "" },
		"bad attempt":     func(e *v1.Event) { e.AttemptId = "a b" },
		"long attempt":    func(e *v1.Event) { e.AttemptId = string(make([]byte, 65)) },
		"pending state":   func(e *v1.Event) { e.State = "SYN_SENT" },
		"no endpoint":     func(e *v1.Event) { e.Dst, e.Dport, e.Protocol = "", 0, "" },
		"connect":         func(e *v1.Event) { e.Type = "connect" },
		"exec": func(e *v1.Event) {
			e.Type, e.Dst, e.Dport, e.Protocol, e.State = "exec", "", 0, "", ""
		},
	} {
		e := settlement("o", "c", "CLOSE")
		change(e)
		if _, _, err := normalize(batch(e), now, time.Hour); err != ErrInvalid {
			t.Error("accepted", name)
		}
	}
}

func TestOutcomeSettlesAttempt(t *testing.T) {
	journal := &memoryJournal{}
	s, _ := Open(t.Context(), journal, time.Hour)
	publish(t, s, "node", attempt("a"), attempt("b"), settlement("oa", "a", "ESTABLISHED"))
	if outcomeOf(s, "a") != "established" || outcomeOf(s, "b") != "" {
		t.Fatal(outcomeOf(s, "a"), outcomeOf(s, "b"))
	}
	publish(t, s, "node", settlement("ob", "b", "CLOSE"))
	if outcomeOf(s, "b") != "closed" || outcomeOf(s, "ob") != "" {
		t.Fatal(outcomeOf(s, "b"), outcomeOf(s, "ob"))
	}
	// A replay is not a new record, and the first outcome of an attempt stands.
	if n := publish(t, s, "node", attempt("b"), settlement("ob", "b", "CLOSE")); n != 0 {
		t.Fatal("replay accepted", n)
	}
	publish(t, s, "node", settlement("late", "a", "CLOSE"))
	if outcomeOf(s, "a") != "established" || outcomeOf(s, "b") != "closed" {
		t.Fatal(outcomeOf(s, "a"), outcomeOf(s, "b"))
	}
	stored, _ := journal.Load(t.Context())
	for _, e := range stored.Events {
		if e.Outcome != "" {
			t.Fatal("journal rows must stay immutable", e)
		}
	}
	restored, err := Open(t.Context(), journal, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if outcomeOf(restored, "a") != "established" || outcomeOf(restored, "b") != "closed" {
		t.Fatal("outcome lost on load")
	}
}

func TestUnmatchedOutcomeIsIgnored(t *testing.T) {
	s, _ := Open(t.Context(), nil, time.Hour)
	exec := &v1.Event{Id: "x", SchemaVersion: 1, Type: "exec", TimestampMs: now.UnixMilli(), Pid: 123, Process: "worker"}
	publish(t, s, "node", attempt("a"), exec)
	publish(t, s, "other", settlement("o1", "a", "CLOSE"))
	pid := settlement("o2", "a", "CLOSE")
	pid.Pid = 124
	publish(t, s, "node", pid, settlement("o3", "unknown", "CLOSE"), settlement("o4", "x", "CLOSE"))
	if outcomeOf(s, "a") != "" || outcomeOf(s, "x") != "" {
		t.Fatal(outcomeOf(s, "a"), outcomeOf(s, "x"))
	}

	s.events = newRing[Event](1)
	publish(t, s, "node", attempt("old"))
	publish(t, s, "node", attempt("new"))
	publish(t, s, "node", settlement("o5", "old", "CLOSE"))
	if len(s.events.values) != 1 || s.events.values["node:o5"].Type != "outcome" {
		t.Fatal(s.events.values)
	}
}

func TestOutcomeKeepsBurstWindow(t *testing.T) {
	// One batch exercises Publish, one batch per record exercises apply.
	for _, split := range []bool{false, true} {
		s, _ := Open(t.Context(), nil, time.Hour)
		var events []*v1.Event
		for i := range 20 {
			id := strconv.Itoa(i)
			events = append(events, attempt(id), settlement("o"+id, id, "CLOSE"))
		}
		if split {
			for _, e := range events {
				publish(t, s, "node", e)
			}
		} else {
			publish(t, s, "node", events...)
		}
		found := s.List("detections", window1h(), now).(Page[Detection])
		if found.Total != 1 || found.Items[0].Rule.Kind != "burst" || found.Items[0].Event.ID != "19" {
			t.Fatal(split, found)
		}
		if w := s.windows[identity{"node", 123}]; len(w) != 20 {
			t.Fatal(split, w)
		}
	}
}

func TestOutcomeProjection(t *testing.T) {
	s, _ := Open(t.Context(), nil, time.Hour)
	exec := &v1.Event{Id: "x", SchemaVersion: 1, Type: "exec", TimestampMs: now.UnixMilli(), Pid: 123, Process: "worker"}
	publish(t, s, "node", exec, attempt("a"), attempt("b"), attempt("c"))
	closed := settlement("oa", "a", "CLOSE")
	closed.TimestampMs += 1000
	// The listed destination and process must not make an outcome fire a rule.
	listed := settlement("oz", "unknown", "CLOSE")
	listed.Dst, listed.Process = "203.0.113.42", "postgres"
	publish(t, s, "node", closed, settlement("ob", "b", "ESTABLISHED"), listed)
	q := window1h()
	if d := s.List("detections", q, now).(Page[Detection]); d.Total != 0 {
		t.Fatal(d)
	}
	m := s.Metrics(q, now)
	var processes, connections int
	for _, p := range m.Trend {
		processes += p.Processes
		connections += p.Connections
	}
	if m.Events != 7 || m.Connections != 3 || m.Failed != 1 || m.Processes != 1 || processes != 1 || connections != 3 {
		t.Fatal(m, processes, connections)
	}
	latest := s.List("processes", q, now).(Page[Event])
	if latest.Total != 1 || latest.Items[0].Type == "outcome" {
		t.Fatal(latest)
	}
	if c := s.List("connections", q, now).(Page[Event]); c.Total != 3 {
		t.Fatal(c)
	}
	q.Type = "outcome"
	if p := s.List("processes", q, now).(Page[Event]); p.Total != 0 {
		t.Fatal(p)
	}
	if p := s.List("events", q, now).(Page[Event]); p.Total != 3 {
		t.Fatal(p)
	}
	// A result selects its attempt, not the record that reported it.
	for outcome, id := range map[string]string{"closed": "a", "established": "b", "pending": "c"} {
		q := window1h()
		q.Outcome = outcome
		for _, view := range []string{"events", "connections"} {
			if p := s.List(view, q, now).(Page[Event]); p.Total != 1 || p.Items[0].ID != id {
				t.Fatal(view, outcome, p)
			}
		}
	}
}

func TestDetectionShowsLiveOutcome(t *testing.T) {
	journal := &memoryJournal{}
	s, _ := Open(t.Context(), journal, time.Hour)
	listed := attempt("a")
	listed.Dst, listed.TimestampMs = "203.0.113.42", time.Now().UnixMilli()
	at := time.Now()
	send := func(e *v1.Event) {
		t.Helper()
		if _, err := s.Publish(t.Context(), &v1.Batch{Agent: "node", Host: "db", Events: []*v1.Event{e}}, at); err != nil {
			t.Fatal(err)
		}
	}
	send(listed)
	end := settlement("o", "a", "CLOSE")
	end.TimestampMs = listed.TimestampMs
	send(end)
	q := Query{Until: at.Add(time.Minute).UnixMilli(), Limit: 10}
	found := s.List("detections", q, at).(Page[Detection])
	if found.Total != 1 || found.Items[0].Event.Outcome != "closed" {
		t.Fatal(found)
	}
	for outcome, total := range map[string]int{"closed": 1, "established": 0, "pending": 0} {
		byOutcome := q
		byOutcome.Outcome = outcome
		if p := s.List("detections", byOutcome, at).(Page[Detection]); p.Total != total {
			t.Fatal(outcome, p)
		}
	}
	if m := s.Metrics(q, at); m.Detections != 1 || m.Open != 1 {
		t.Fatal(m.Detections, m.Open)
	}
	id := found.Items[0].ID
	if s.alerts.values[id].Event.Outcome != "" {
		t.Fatal("stored evidence changed")
	}
	d, err := s.Acknowledge(t.Context(), id)
	if err != nil || d.Event.Outcome != "closed" {
		t.Fatal(d, err)
	}
	again, err := s.Acknowledge(t.Context(), id)
	if err != nil || again.Event.Outcome != "closed" {
		t.Fatal(again, err)
	}
	if m := s.Metrics(q, at); m.Detections != 1 || m.Open != 0 {
		t.Fatal(m.Detections, m.Open)
	}
	stored, _ := journal.Load(t.Context())
	if slices.ContainsFunc(stored.Detections, func(d Detection) bool { return d.Event.Outcome != "" }) {
		t.Fatal("journal rows must stay immutable")
	}
}
