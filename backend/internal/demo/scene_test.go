package demo

import (
	"context"
	"github.com/GhostYT23/Sentinel/backend/internal/monitor"
	"google.golang.org/protobuf/proto"
	"testing"
	"time"
)

func TestScenario(t *testing.T) {
	now := time.Unix(1700000000, 0)
	batches, replay := Batches(now), Batches(now)
	ids := map[string]bool{}
	previous := now.Add(-time.Hour).UnixMilli()
	policyHits, bursts := 0, 0
	for i, b := range batches {
		if len(b.Events) > 256 || !proto.Equal(b, replay[i]) {
			t.Fatal("unstable or oversized batch", i)
		}
		if len(b.Events) > 20 {
			bursts++
		}
		for _, e := range b.Events {
			if ids[e.Id] || e.TimestampMs < previous || e.TimestampMs > now.UnixMilli() {
				t.Fatal("bad timeline", e)
			}
			previous = e.TimestampMs
			ids[e.Id] = true
			if e.Dst == "203.0.113.42" {
				policyHits++
			}
		}
	}
	if policyHits != 2 || bursts != 2 || len(ids) < 1500 {
		t.Fatal(policyHits, bursts, len(ids))
	}
	for i := range fleet {
		b := Next(now, i)
		if b.Observed != batches[len(batches)-len(fleet)+i].Observed+1 || ids[b.Events[0].Id] {
			t.Fatal(b)
		}
	}
}

func TestSeedThroughMonitor(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1700000000, 0)
	state, err := monitor.Open(ctx, nil, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	for _, b := range Batches(now) {
		n, err := state.Publish(ctx, b, now)
		if err != nil || int(n) != len(b.Events) {
			t.Fatal(n, err, b.Host)
		}
		count += int(n)
	}
	q := monitor.Query{Since: now.Add(-time.Hour).UnixMilli(), Until: now.UnixMilli(), Limit: 100}
	m := state.Metrics(q, now)
	if m.Hosts != 5 || m.Agents != 5 || m.Events != count || m.Connections < 1000 {
		t.Fatal(m)
	}
	detected := map[string]bool{}
	for _, d := range state.List("detections", q, now).(monitor.Page[monitor.Detection]).Items {
		detected[d.Rule.Kind] = true
	}
	if len(detected) != 3 {
		t.Fatal(detected)
	}
	t.Logf("events=%d connections=%d detections=%d", count, m.Connections, m.Detections)
}
