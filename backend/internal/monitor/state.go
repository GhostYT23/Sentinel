package monitor

import (
	"context"
	"sync"
	"time"

	v1 "github.com/GhostYT23/Sentinel/backend/gen/v1"
)

// Change is one durable append. Hydration replays stored decisions, never
// evaluates old events against a newer policy.
type Change struct {
	Agents     []Agent
	Rules      []Rule
	Events     []Event
	Detections []Detection
}
type Journal interface {
	Load(context.Context) (Change, error)
	Append(context.Context, Change) error
	Ping(context.Context) error
}

// A bounded projection keeps query work and memory independent of retention.
// The cursor points to the oldest entry once the ring fills.
type ring[T any] struct {
	values        map[string]T
	keys          []string
	limit, cursor int
}

func newRing[T any](limit int) ring[T] { return ring[T]{values: make(map[string]T), limit: limit} }
func (r *ring[T]) put(key string, value T) (evicted T, removed bool) {
	if _, ok := r.values[key]; !ok {
		if len(r.keys) < r.limit {
			r.keys = append(r.keys, key)
		} else {
			oldest := r.keys[r.cursor]
			evicted, removed = r.values[oldest]
			delete(r.values, oldest)
			r.keys[r.cursor] = key
			r.cursor = (r.cursor + 1) % r.limit
		}
	}
	r.values[key] = value
	return
}

type State struct {
	mu        sync.RWMutex
	writers   chan struct{}
	journal   Journal
	retention time.Duration
	agents    map[string]Agent
	rules     map[string]Rule
	events    ring[Event]
	alerts    ring[Detection]
	windows   map[identity]window
	refs      map[identity]int
	changed   chan struct{}
}

func Open(ctx context.Context, db Journal, retention time.Duration) (*State, error) {
	s := &State{
		writers:   make(chan struct{}, 1),
		journal:   db,
		retention: retention,
		agents:    make(map[string]Agent),
		rules:     make(map[string]Rule),
		events:    newRing[Event](MaxEvents),
		alerts:    newRing[Detection](MaxAlerts),
		windows:   make(map[identity]window),
		refs:      make(map[identity]int),
		changed:   make(chan struct{}),
	}
	s.apply(Change{Rules: defaults()})
	if db != nil {
		c, err := db.Load(ctx)
		if err != nil {
			return nil, err
		}
		s.apply(c)
	}
	return s, nil
}

func (s *State) Healthy(ctx context.Context) bool {
	return s.journal == nil || s.journal.Ping(ctx) == nil
}

func (s *State) Changed() <-chan struct{} {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.changed
}

// Keep slow database writes outside the read lock. A single admission slot
// serializes modifications and provides backpressure to retrying gRPC clients.
func (s *State) acquire(ctx context.Context) bool {
	timer := time.NewTimer(750 * time.Millisecond)
	defer timer.Stop()
	select {
	case s.writers <- struct{}{}:
		return true
	case <-ctx.Done():
	case <-timer.C:
	}
	return false
}
func (s *State) release() { <-s.writers }
func (s *State) commit(ctx context.Context, c Change) error {
	if s.journal != nil && s.journal.Append(ctx, c) != nil {
		return ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apply(c)
	close(s.changed)
	s.changed = make(chan struct{})
	return nil
}

func (s *State) apply(c Change) {
	for _, a := range c.Agents {
		s.agents[a.Agent] = a
	}
	for _, r := range c.Rules {
		s.rules[r.ID] = r
	}
	for _, e := range c.Events {
		id := e.identity()
		s.refs[id]++
		if old, ok := s.events.put(e.key(), e); ok {
			k := old.identity()
			s.refs[k]--
			if s.refs[k] == 0 {
				delete(s.refs, k)
				delete(s.windows, k)
			}
		}
		switch e.Type {
		case "connect":
			s.windows[id], _ = s.windows[id].advance(e.Timestamp)
		case "outcome": // Settles an earlier attempt, so the burst continues.
		default:
			delete(s.windows, id)
		}
	}
	// A second pass, so a replayed attempt journaled after its outcome still joins on load.
	for _, e := range c.Events {
		if e.Type == "outcome" {
			s.settle(e)
		}
	}
	for _, d := range c.Detections {
		s.alerts.put(d.ID, d)
	}
}

// settle records an outcome on its attempt in the projection. It must come from
// the same agent and PID. The first outcome of an attempt stands.
func (s *State) settle(e Event) {
	key := e.Agent + ":" + e.Attempt
	c, ok := s.events.values[key]
	if !ok || c.Type != "connect" || c.PID != e.PID || c.Outcome != "" {
		return
	}
	c.Outcome = "closed"
	if e.State == "ESTABLISHED" {
		c.Outcome = "established"
	}
	s.events.values[key] = c
}

// overlay adds the current outcome to a copy of stored evidence. The caller
// holds the read lock or the writer slot.
func (s *State) overlay(d Detection) Detection {
	if e, ok := s.events.values[d.Event.key()]; ok && e.PID == d.Event.PID {
		d.Event.Outcome = e.Outcome
	}
	return d
}

func (s *State) Publish(ctx context.Context, b *v1.Batch, now time.Time) (uint32, error) {
	a, ev, err := normalize(b, now, s.retention)
	if err != nil {
		return 0, err
	}
	if !s.acquire(ctx) {
		return 0, ErrQuota
	}
	defer s.release()
	if prev, exists := s.agents[a.Agent]; exists {
		if prev.Host != a.Host {
			return 0, ErrInvalid
		}
	} else if len(s.agents) >= MaxAgents {
		return 0, ErrQuota
	}
	// Compact normalized events in place. The write index never exceeds the read index.
	c := Change{Agents: []Agent{a}, Events: ev[:0]}
	seen := make(map[string]bool, len(ev))
	pending := make(map[identity]window)
	for _, e := range ev {
		k := e.key()
		if _, ok := s.events.values[k]; ok || seen[k] {
			continue
		}
		seen[k] = true
		c.Events = append(c.Events, e)
		if e.Type == "outcome" {
			continue
		}
		id := e.identity()
		if e.Type != "connect" {
			pending[id] = nil
			continue
		}
		w, ok := pending[id]
		if !ok {
			// advance only reslices from the front and appends beyond the
			// committed length. With the writer slot held, tentative entries
			// are invisible until apply replays this batch after a durable write.
			w = s.windows[id]
		}
		var count int
		pending[id], count = w.advance(e.Timestamp)
		for _, r := range s.rules {
			if d, ok := r.match(e, count); ok {
				if _, exists := s.alerts.values[d.ID]; !exists {
					c.Detections = append(c.Detections, d)
				}
			}
		}
	}
	if err := s.commit(ctx, c); err != nil {
		return 0, err
	}
	return uint32(len(c.Events)), nil
}

func (s *State) Save(ctx context.Context, r Rule) (Rule, error) {
	if err := r.validate(); err != nil {
		return Rule{}, err
	}
	if !s.acquire(ctx) {
		return Rule{}, ErrQuota
	}
	defer s.release()
	current := s.rules[r.ID]
	if r.Version == 0 && current.Version > 0 {
		return Rule{}, ErrExists
	}
	if r.Version != current.Version {
		return Rule{}, ErrConflict
	}
	if current.Version == 0 && len(s.rules) >= MaxRules {
		return Rule{}, ErrQuota
	}
	r.Version++
	return r, s.commit(ctx, Change{Rules: []Rule{r}})
}
func (s *State) Acknowledge(ctx context.Context, id string) (Detection, error) {
	if !s.acquire(ctx) {
		return Detection{}, ErrQuota
	}
	defer s.release()
	d, ok := s.alerts.values[id]
	if !ok || d.Timestamp <= time.Now().Add(-s.retention).UnixMilli() {
		return Detection{}, ErrMissing
	}
	if d.Status == "acknowledged" {
		return s.overlay(d), nil
	}
	d.Status = "acknowledged"
	err := s.commit(ctx, Change{Detections: []Detection{d}})
	return s.overlay(d), err
}
