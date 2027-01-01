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
