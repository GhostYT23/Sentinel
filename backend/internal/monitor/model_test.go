package monitor

import (
	v1 "github.com/GhostYT23/Sentinel/backend/gen/v1"
	"testing"
	"time"
)

var now = time.Unix(1_800_000_000, 0)

func sample() *v1.Batch {
	return &v1.Batch{Agent: "agent", Host: "db", Events: []*v1.Event{{Id: "1", SchemaVersion: 1, Type: "connect", TimestampMs: now.UnixMilli(), Pid: 123, Process: "worker", Protocol: "tcp", Dst: "::ffff:203.0.113.42", Dport: 9876}}}
}

func TestNormalize(t *testing.T) {
	_, ev, err := normalize(sample(), now, time.Hour)
	if err != nil || ev[0].Dst != "203.0.113.42" || ev[0].PPID != nil {
		t.Fatal(ev, err)
	}
	for _, change := range []func(*v1.Batch){
		func(b *v1.Batch) { b.Events[0].Type = "exec" },
		func(b *v1.Batch) { b.Events[0].Process = "oops\n" },
		func(b *v1.Batch) { b.Events[0].Dst = "example.org" },
		func(b *v1.Batch) { b.Events[0].SchemaVersion = 2 },
		func(b *v1.Batch) { b.Host = "bad/name" },
		func(b *v1.Batch) { b.Events = make([]*v1.Event, 257) },
		func(b *v1.Batch) { b.Events[0].TimestampMs += 61000 },
		func(b *v1.Batch) { b.Events[0].Dport = 65536 },
	} {
		b := sample()
		change(b)
		if _, _, err := normalize(b, now, time.Hour); err == nil {
			t.Errorf("accepted %v", b)
		}
	}
}

func TestRules(t *testing.T) {
	_, ev, _ := normalize(sample(), now, time.Hour)
	e := ev[0]
	for _, r := range defaults() {
		if err := r.validate(); err != nil {
			t.Fatal(r, err)
		}
		if _, ok := r.match(e, 1); ok != (r.Kind == "destination") {
			t.Fatal(r)
		}
		e.Process = "postgres"
		if _, ok := r.match(e, 20); !ok {
			t.Fatal(r)
		}
		e.Process = "worker"
		r.Enabled = false
		if _, ok := r.match(e, 20); ok {
			t.Fatal(r)
		}
		r.Value = ""
		if r.validate() == nil {
			t.Fatal("empty condition")
		}
	}
	var w window
	for _, tc := range [][2]int64{{100, 1}, {101, 2}, {99, 0}, {60100, 2}, {120100, 1}} {
		var n int
		if w, n = w.advance(tc[0]); n != int(tc[1]) {
			t.Fatal(w, n)
		}
	}
}
