package monitor

import (
	"fmt"
	"testing"
	"time"
)

// Isolate an unfiltered first-page request against a full hot projection.
func BenchmarkEventPage(b *testing.B) {
	s, err := Open(b.Context(), nil, time.Hour)
	if err != nil {
		b.Fatal(err)
	}
	for i := range MaxEvents {
		e := Event{ID: fmt.Sprint(i), Agent: "node", Host: "db", Timestamp: now.UnixMilli() - int64(i), PID: uint32(i%256 + 1), Type: "exec"}
		s.events.put(e.key(), e)
	}
	q := Query{Until: now.UnixMilli(), Limit: 100}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.List("events", q, now)
	}
}

func TestProcessAndMetrics(t *testing.T) {
	s, _ := Open(t.Context(), nil, time.Hour)
	batch := sample()
	if _, err := s.Publish(t.Context(), batch, now); err != nil {
		t.Fatal(err)
	}
	e := batch.Events[0]
	e.Id, e.Type, e.Dst, e.Protocol, e.Dport, e.TimestampMs = "exit", "exit", "", "", 0, now.Add(time.Second).UnixMilli()
	if _, err := s.Publish(t.Context(), batch, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	q := Query{Until: now.Add(time.Minute).UnixMilli(), Since: now.UnixMilli(), Limit: 10}
	m := s.Metrics(q, now.Add(time.Minute))
	if m.Hosts != 0 || m.Agents != 0 || m.Processes != 1 || m.Events != 2 || m.Connections != 1 || m.Detections != 1 || m.Trend[0].Events != 2 {
		t.Fatal(m)
	}
	p := s.List("processes", q, now).(Page[Event])
	if p.Total != 1 || p.Items[0].Type != "exit" {
		t.Fatal(p)
	}
	q.Type = "connect"
	p = s.List("connections", q, now).(Page[Event])
	if p.Total != 1 || p.Items[0].ID != "1" {
		t.Fatal(p)
	}
}

func TestEventPageMatchesFullSort(t *testing.T) {
	s, _ := Open(t.Context(), nil, time.Hour)
	var all []eventRank
	for i := range 3000 {
		e := Event{ID: fmt.Sprint(i), Agent: "node", Host: "db", Timestamp: now.UnixMilli() - int64(i%13), PID: uint32(i + 1), Type: "connect"}
		s.events.put(e.key(), e)
		all = append(all, eventRank{e.key(), e.Timestamp})
	}
	for _, asc := range []bool{false, true} {
		for _, offset := range []int{0, 1, 100, 800, 2750, 3000, 3100} {
			for _, limit := range []int{1, 100, 500} {
				q := Query{Until: now.UnixMilli(), Limit: limit, Offset: offset, Asc: asc}
				want := page(q, all, compareEvents)
				for _, view := range []string{"events", "connections", "processes"} {
					got := s.List(view, q, now).(Page[Event])
					if got.Total != len(all) || len(got.Items) != len(want.Items) {
						t.Fatalf("%s offset %d limit %d: total %d length %d", view, offset, limit, got.Total, len(got.Items))
					}
					for i, e := range got.Items {
						if e.key() != want.Items[i].key {
							t.Fatalf("%s offset %d limit %d asc %v: got %s want %s", view, offset, limit, asc, e.key(), want.Items[i].key)
						}
					}
				}
			}
		}
	}
}

func TestSearchMatchesDisplayedValues(t *testing.T) {
	v4 := Event{Timestamp: 1, Type: "connect", Src: "192.0.2.1", Sport: 50000, Dst: "203.0.113.42", Dport: 443, Outcome: "closed"}
	v6 := Event{Timestamp: 1, Type: "connect", Src: "2001:db8::1", Sport: 50000, Dst: "2001:db8::2", Dport: 443}
	exec := Event{Timestamp: 1, Type: "exec", Process: "worker", PID: 77}
	for _, tc := range []struct {
		q    string
		e    Event
		want bool
	}{
		{"203.0.113.42:443", v4, true},
		{"113.42", v4, true},
		{"443", v4, true},
		{"closed", v4, true},
		{"established", v4, false},
		{"203.0.113.42:80", v4, false},
		{"[2001:db8::2]:443", v6, true},
		{"2001:db8::2", v6, true},
		{"[2001:db8::1]:50000", v6, true},
		{"77", exec, true},
		{":0", exec, false},
	} {
		if got := (Query{Until: 2, Q: tc.q}).match(tc.e); got != tc.want {
			t.Errorf("search %q in %s: %v", tc.q, tc.e.Type, got)
		}
	}
}

func TestAgentsKeepTheirOrder(t *testing.T) {
	now := time.UnixMilli(1_000_000)
	s := &State{retention: time.Hour, agents: map[string]Agent{
		"a": {Agent: "a", Host: "web"},
		"b": {Agent: "b", Host: "api"},
		"c": {Agent: "c", Host: "web"},
	}}
	// Whoever reported last must not change the order of the rows.
	for _, latest := range []string{"a", "b", "c"} {
		for id, a := range s.agents {
			a.LastSeen = now.UnixMilli() - 5000
			if id == latest {
				a.LastSeen = now.UnixMilli()
			}
			s.agents[id] = a
		}
		order := ""
		for _, a := range s.List("agents", Query{Limit: 10, Asc: true}, now).(Page[Agent]).Items {
			order += a.Agent
		}
		if order != "bac" {
			t.Errorf("%s reported last: order %s", latest, order)
		}
	}
}

func TestContainerFilterAcceptsAPrefix(t *testing.T) {
	e := Event{Timestamp: 1, Container: "0123abcd4567"}
	for filter, want := range map[string]bool{"": true, "0123": true, "0123ABCD4567": true, "123": false, "0123abcd45678": false} {
		if got := (Query{Until: 2, Container: filter}).match(e); got != want {
			t.Errorf("container %q: %v", filter, got)
		}
	}
}

func TestRulesAreListedByName(t *testing.T) {
	s := &State{rules: map[string]Rule{"1": {ID: "1", Name: "beta"}, "2": {ID: "2", Name: "Alpha"}, "3": {ID: "3", Name: "beta"}}}
	order := ""
	for _, r := range s.List("rules", Query{Limit: 10, Asc: true}, time.UnixMilli(1)).(Page[Rule]).Items {
		order += r.ID
	}
	if order != "213" {
		t.Fatal(order)
	}
}
