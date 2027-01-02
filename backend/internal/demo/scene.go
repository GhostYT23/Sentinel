// Package demo generates a reproducible hour of synthetic activity. Only the
// in-memory demo server calls it. All public addresses are documentation ranges.
package demo

import (
	"fmt"
	"time"

	v1 "github.com/GhostYT23/Sentinel/backend/gen/v1"
)

type service struct {
	host, app, container, address string
	targets                       []string
	ports                         []uint32
}

var fleet = []service{
	{"edge-01", "nginx", "ingress", "10.42.0.10", []string{"10.42.0.11", "10.42.0.11", "10.42.0.14"}, []uint32{8443, 8443, 6379}},
	{"api-01", "api-server", "checkout", "10.42.0.11", []string{"10.42.0.12", "10.42.0.14", "198.51.100.27", "10.42.0.13"}, []uint32{5432, 6379, 443, 9000}},
	{"db-01", "postgres", "ledger", "10.42.0.12", []string{"10.42.0.15"}, []uint32{5432}},
	{"jobs-01", "worker", "jobs", "10.42.0.13", []string{"10.42.0.12", "192.0.2.52", "10.42.0.14", "198.51.100.8"}, []uint32{5432, 443, 6379, 443}},
	{"cache-01", "redis-server", "sessions", "10.42.0.14", []string{"10.42.0.16"}, []uint32{6379}},
}

func heartbeat(index int, tick int) *v1.Batch {
	s := fleet[index]
	return &v1.Batch{Agent: fmt.Sprintf("node-%d", index+1), Host: s.host, Version: "0.1.0-beta.2", Capabilities: []string{"exec", "exit", "fork", "connect"}, Capacity: 4096, Uptime: uint64(7200 + tick)}
}

func event(s service, id, kind string, at time.Time, process string, pid, parent uint32) *v1.Event {
	e := &v1.Event{Id: id, SchemaVersion: 1, Type: kind, Process: process, TimestampMs: at.UnixMilli(), Pid: pid}
	if parent != 0 {
		e.Ppid = &parent
	}
	if parent >= 100 {
		e.Container = s.container
	}
	return e
}

func connect(s service, id string, at time.Time, index int) *v1.Event {
	e := event(s, id, "connect", at, s.app, 201, 100)
	target := index % len(s.targets)
	e.Protocol, e.State = "tcp", "SYN_SENT"
	e.Src, e.Sport = s.address, uint32(32768+index%30000)
	e.Dst, e.Dport = s.targets[target], s.ports[target]
	return e
}

// outcome settles an attempt made by connect.
func outcome(attempt *v1.Event, id string, at time.Time, state string) *v1.Event {
	return &v1.Event{
		Id:            id,
		SchemaVersion: 1,
		Type:          "outcome",
		TimestampMs:   at.UnixMilli(),
		Pid:           attempt.Pid,
		Ppid:          attempt.Ppid,
		Process:       attempt.Process,
		Container:     attempt.Container,
		Protocol:      attempt.Protocol,
		Src:           attempt.Src,
		Sport:         attempt.Sport,
		Dst:           attempt.Dst,
		Dport:         attempt.Dport,
		State:         state,
		AttemptId:     attempt.Id,
	}
}

// Batches is chronological even across hosts. The job worker has two brief
// bursts and contacts a policy-listed address. A database occasionally opens
// a replication connection. The burst attempts and one of the two listed
// destination attempts close before established. Neither observation
// establishes compromise.
func Batches(now time.Time) []*v1.Batch {
	var batches []*v1.Batch
	counts := [5]uint64{}
	serial := 0
	for minute := 0; minute < 60; minute++ {
		start := now.Add(time.Duration(minute-60) * time.Minute)
		for i, s := range fleet {
			batch := heartbeat(i, minute*60)
			first := start.Add(time.Duration(12*i) * time.Second)
			add := func(e *v1.Event) { batch.Events = append(batch.Events, e) }
			id := func() string { serial++; return fmt.Sprintf("seed-%06d", serial) }
			if minute == 0 {
				add(event(s, id(), "exec", first, "systemd", 1, 0))
				add(event(s, id(), "exec", first.Add(time.Millisecond), "containerd", 100, 1))
				add(event(s, id(), "fork", first.Add(2*time.Millisecond), "containerd", 201, 100))
				add(event(s, id(), "exec", first.Add(3*time.Millisecond), s.app, 201, 100))
			}
			if minute%3 == i%3 {
				pid := uint32(1000 + minute)
				add(event(s, id(), "fork", first.Add(time.Second), s.app, pid, 201))
				add(event(s, id(), "exec", first.Add(2*time.Second), "healthcheck", pid, 201))
				add(event(s, id(), "exit", first.Add(3*time.Second), "healthcheck", pid, 201))
			}
			n := 2 + (minute*17+i*7)%11
			if i == 2 {
				n = 0
				if minute%13 == 5 {
					n = 1
				}
			}
			burst := i == 3 && (minute == 41 || minute == 56)
			if burst {
				n = 38
			}
			for k := 0; k < n; k++ {
				at := first.Add(4*time.Second + time.Duration(k)*180*time.Millisecond)
				e := connect(s, id(), at, minute*100+k)
				listed := i == 3 && (minute == 48 || minute == 58) && k == 0
				if listed {
					e.Dst = "203.0.113.42"
					e.Dport = 443
				}
				add(e)
				state := "ESTABLISHED"
				if burst || listed && minute == 48 {
					state = "CLOSE"
				}
				add(outcome(e, id(), at.Add(2*time.Millisecond), state))
			}
			counts[i] += uint64(len(batch.Events))
			batch.Observed, batch.Transmitted = counts[i], counts[i]
			batches = append(batches, batch)
		}
	}
	return batches
}

// Next advances a fixed, repeating schedule. The server supplies the clock.
// Each connecting host settles its previous attempt along with the next one.
func Next(now time.Time, seq int) *v1.Batch {
	i := seq % len(fleet)
	b := heartbeat(i, 3600+2*seq)
	s := fleet[i]
	// Continue counters from the deterministic seed, including heartbeat-only ticks.
	round := seq / len(fleet)
	b.Observed = initial[i] + uint64(round+1)
	e := connect(s, fmt.Sprintf("live-%d", seq), now, seq)
	if i == 2 {
		e = event(s, e.Id, "exec", now, "healthcheck", uint32(3000+seq%10000), 201)
	} else if round > 0 {
		b.Observed = initial[i] + uint64(2*round+1)
		last := seq - len(fleet)
		previous := connect(s, fmt.Sprintf("live-%d", last), now, last)
		b.Events = append(b.Events, outcome(previous, previous.Id+"-end", now, "ESTABLISHED"))
	}
	b.Events = append(b.Events, e)
	b.Transmitted = b.Observed
	return b
}

var initial = func() [5]uint64 {
	var counts [5]uint64
	for i, b := range Batches(time.Unix(0, 0)) {
		counts[i%len(fleet)] = b.Observed
	}
	return counts
}()
