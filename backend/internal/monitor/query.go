package monitor

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Query struct {
	Since, Until                                        int64
	Q, Host, Process, Container, Type, Severity, Status string
	PID                                                 uint32
	Limit, Offset                                       int
	Asc                                                 bool
}

type Point struct {
	Timestamp   int64 `json:"timestamp"`
	Events      int   `json:"events"`
	Connections int   `json:"connections"`
}

type Metrics struct {
	Hosts       int     `json:"hosts"`
	Agents      int     `json:"agents"`
	Processes   int     `json:"processes"`
	Connections int     `json:"connections"`
	Detections  int     `json:"detections"`
	Rate        float64 `json:"rate"`
	Events      int     `json:"events"`
	Trend       []Point `json:"trend"`
}

func (q Query) includes(ts int64) bool { return ts >= q.Since && ts <= q.Until }
func (q Query) search(fields ...string) bool {
	if q.Q == "" {
		return true
	}
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), q.Q) {
			return true
		}
	}
	return false
}
func (q Query) match(e Event) bool {
	return q.includes(e.Timestamp) && (q.Host == "" || q.Host == e.Host) && (q.Process == "" || q.Process == e.Process) && (q.Container == "" || q.Container == e.Container) && (q.Type == "" || q.Type == e.Type) && (q.PID == 0 || q.PID == e.PID) && (q.Q == "" || q.search(e.Host, e.Agent, e.ID, e.Process, e.Container, e.Type, e.Protocol, e.State, e.Src, e.Dst, strconv.Itoa(int(e.PID)), strconv.Itoa(int(e.Dport)), strconv.Itoa(int(e.Sport))))
}

type Page[T any] struct {
	Items []T `json:"items"`
	Total int `json:"total"`
}

func page[T any](q Query, items []T, compare func(a, b T) int) Page[T] {
	slices.SortFunc(items, func(a, b T) int {
		if q.Asc {
			return compare(a, b)
		}
		return compare(b, a)
	})
	n := len(items)
	lo := min(q.Offset, n)
	return Page[T]{items[lo:min(lo+q.Limit, n)], n}
}

// Rank by compact keys so a first-page request copies at most limit events.
type eventRank struct {
	key       string
	timestamp int64
}

func compareEvents(a, b eventRank) int {
	return cmp.Or(cmp.Compare(a.timestamp, b.timestamp), cmp.Compare(a.key, b.key))
}

type processID struct {
	host string
	pid  uint32
}

func (s *State) List(view string, q Query, now time.Time) any {
	q.Since = max(q.Since, now.Add(-s.retention).UnixMilli())
	q.Q = strings.ToLower(q.Q)
	s.mu.RLock()
	defer s.mu.RUnlock()
	switch view {
	case "rules":
		rs := []Rule{}
		for _, r := range s.rules {
			if q.search(r.ID, r.Name, r.Kind, r.Value) {
				rs = append(rs, r)
			}
		}
		return page(q, rs, func(a, b Rule) int { return cmp.Compare(a.ID, b.ID) })
	case "agents", "hosts":
		as := []Agent{}
		byHost := map[string]Agent{}
		for _, a := range s.agents {
			if a.LastSeen < now.Add(-s.retention).UnixMilli() || (q.Host != "" && a.Host != q.Host) || !q.search(a.Host, a.Agent, a.Version) {
				continue
			}
			a.Online = a.LastSeen >= now.Add(-30*time.Second).UnixMilli()
			if view == "agents" {
				as = append(as, a)
			} else if old := byHost[a.Host]; old.LastSeen < a.LastSeen || old.LastSeen == a.LastSeen && a.Agent > old.Agent {
				byHost[a.Host] = a
			}
		}
		for _, a := range byHost {
			as = append(as, a)
		}
		return page(q, as, func(a, b Agent) int {
			return cmp.Or(cmp.Compare(a.LastSeen, b.LastSeen), cmp.Compare(a.Agent, b.Agent))
		})
	case "detections":
		ds := []Detection{}
		for _, d := range s.alerts.values {
			if (q.Severity == "" || q.Severity == d.Rule.Severity) && (q.Status == "" || q.Status == d.Status) {
				filter := q
				if q.search(d.Rule.ID, d.Rule.Name, d.ID) {
					filter.Q = ""
				}
				if filter.match(d.Event) {
					ds = append(ds, d)
				}
			}
		}
		return page(q, ds, func(a, b Detection) int {
			return cmp.Or(cmp.Compare(a.Timestamp, b.Timestamp), cmp.Compare(a.ID, b.ID))
		})
	default:
		ranks := make([]eventRank, 0, len(s.events.values))
		latest := make(map[processID]eventRank)
		for key, e := range s.events.values {
			if view == "connections" && e.Type != "connect" || !q.match(e) {
				continue
			}
			rank := eventRank{key, e.Timestamp}
			if view == "processes" {
				k := processID{e.Host, e.PID}
				if prev, ok := latest[k]; !ok || compareEvents(rank, prev) > 0 {
					latest[k] = rank
				}
			} else {
				ranks = append(ranks, rank)
			}
		}
		for _, rank := range latest {
			ranks = append(ranks, rank)
		}
		selected := page(q, ranks, compareEvents)
		events := make([]Event, len(selected.Items))
		for i, rank := range selected.Items {
			events[i] = s.events.values[rank.key]
		}
		return Page[Event]{events, selected.Total}
	}
}

func (s *State) Metrics(q Query, now time.Time) Metrics {
	s.mu.RLock()
	defer s.mu.RUnlock()
	const bins = 30
	m := Metrics{Trend: make([]Point, bins)}
	if q.Since == 0 {
		q.Since = now.Add(-time.Hour).UnixMilli()
	}
	width := max(1, (q.Until-q.Since+bins)/bins)
	for i := range m.Trend {
		m.Trend[i].Timestamp = q.Since + int64(i)*width
	}
	hosts := map[string]bool{}
	for _, a := range s.agents {
		if a.LastSeen >= now.Add(-30*time.Second).UnixMilli() {
			m.Agents++
			hosts[a.Host] = true
		}
	}
	m.Hosts = len(hosts)
	observed := map[processID]bool{}
	cutoff := now.Add(-s.retention).UnixMilli()
	for _, e := range s.events.values {
		if !q.includes(e.Timestamp) || e.Timestamp < cutoff {
			continue
		}
		m.Events++
		p := &m.Trend[(e.Timestamp-q.Since)/width]
		p.Events++
		if e.Type == "connect" {
			p.Connections++
			m.Connections++
		}
		observed[processID{e.Host, e.PID}] = true
	}
	m.Processes = len(observed)
	for _, d := range s.alerts.values {
		if d.Timestamp >= cutoff && q.includes(d.Timestamp) {
			m.Detections++
		}
	}
	m.Rate = float64(m.Events) * 1000 / float64(max(1000, q.Until-q.Since))
	return m
}
