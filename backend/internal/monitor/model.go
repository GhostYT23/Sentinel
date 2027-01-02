// Package monitor validates, correlates and projects telemetry for one writer.
package monitor

import (
	"errors"
	"net/netip"
	"regexp"
	"time"
	"unicode"
	"unicode/utf8"

	v1 "github.com/GhostYT23/Sentinel/backend/gen/v1"
	"google.golang.org/protobuf/proto"
)

const (
	MaxMessage = 1 << 20
	MaxBatch   = 256
	MaxAgents  = 1024
	MaxRules   = 64
	MaxEvents  = 50000
	MaxAlerts  = 5000
)

var (
	ID             = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	ErrInvalid     = errors.New("invalid telemetry")
	ErrQuota       = errors.New("capacity reached")
	ErrUnavailable = errors.New("storage unavailable")
	ErrConflict    = errors.New("rule changed since it was opened, reopen it to edit the latest version")
	ErrExists      = errors.New("another rule already uses this ID")
	ErrMissing     = errors.New("unknown detection")
)

type Event struct {
	ID        string  `json:"id"`
	Type      string  `json:"type"`
	Timestamp int64   `json:"timestamp"`
	Host      string  `json:"host"`
	Agent     string  `json:"agent"`
	PID       uint32  `json:"pid"`
	PPID      *uint32 `json:"ppid"`
	Process   string  `json:"process"`
	Container string  `json:"container"`
	Protocol  string  `json:"protocol"`
	Src       string  `json:"src"`
	Sport     uint32  `json:"sport"`
	Dst       string  `json:"dst"`
	Dport     uint32  `json:"dport"`
	State     string  `json:"state"`
	// Attempt names the connect event that an outcome settles.
	Attempt string `json:"attempt"`
	// Outcome is set on connect events in the projection only, never journaled.
	Outcome string `json:"outcome"`
}

type Agent struct {
	Agent        string   `json:"agent"`
	Host         string   `json:"host"`
	Version      string   `json:"version"`
	Capabilities []string `json:"capabilities"`
	Observed     uint64   `json:"observed"`
	Transmitted  uint64   `json:"transmitted"`
	Dropped      uint64   `json:"dropped"`
	Queued       uint32   `json:"queued"`
	Capacity     uint32   `json:"capacity"`
	Uptime       uint64   `json:"uptime"`
	Online       bool     `json:"online"`
	LastSeen     int64    `json:"lastSeen"`
}

func printable(s string, max int) bool {
	if len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func address(s string) (string, bool) {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" {
		return "", false
	}
	return ip.Unmap().String(), true
}

func validHeader(b *v1.Batch) bool {
	if b == nil || !ID.MatchString(b.Agent) || !ID.MatchString(b.Host) || !printable(b.Version, 64) {
		return false
	}
	if len(b.Capabilities) > 32 || b.Queued > b.Capacity || len(b.Events) > MaxBatch || proto.Size(b) > MaxMessage {
		return false
	}
	for _, s := range b.Capabilities {
		if !printable(s, 64) {
			return false
		}
	}
	return true
}

func validEvent(r *v1.Event, now time.Time, retention time.Duration) bool {
	if r == nil || !ID.MatchString(r.Id) || r.SchemaVersion != 1 || r.Pid == 0 {
		return false
	}
	// Tolerate modest clock skew, but never store rows that are already expired.
	if r.TimestampMs <= now.Add(-retention).UnixMilli() || r.TimestampMs > now.Add(time.Minute).UnixMilli() {
		return false
	}
	return printable(r.Process, 64) && printable(r.Container, 128) && printable(r.State, 32)
}

// endpoints canonicalizes both addresses. An unknown source stays empty.
func (e *Event) endpoints() bool {
	if e.Protocol != "tcp" || e.Dport == 0 || e.Dport > 65535 || e.Sport > 65535 {
		return false
	}
	var ok bool
	if e.Dst, ok = address(e.Dst); !ok {
		return false
	}
	if e.Src != "" {
		e.Src, ok = address(e.Src)
	}
	return ok
}

func (e *Event) hasNetworkFields() bool {
	return e.Src != "" || e.Dst != "" || e.Protocol != "" || e.State != "" || e.Sport != 0 || e.Dport != 0
}

// normalize rejects the whole batch on the first invalid record.
func normalize(b *v1.Batch, now time.Time, retention time.Duration) (Agent, []Event, error) {
	if !validHeader(b) {
		return Agent{}, nil, ErrInvalid
	}
	a := Agent{
		Agent:        b.Agent,
		Host:         b.Host,
		Version:      b.Version,
		Capabilities: append([]string{}, b.Capabilities...),
		Observed:     b.Observed,
		Transmitted:  b.Transmitted,
		Dropped:      b.Dropped,
		Queued:       b.Queued,
		Capacity:     b.Capacity,
		Uptime:       b.Uptime,
		Online:       true,
		LastSeen:     now.UnixMilli(),
	}
	out := make([]Event, 0, len(b.Events))
	for _, r := range b.Events {
		if !validEvent(r, now, retention) {
			return Agent{}, nil, ErrInvalid
		}
		e := Event{
			ID:        r.Id,
			Type:      r.Type,
			Timestamp: r.TimestampMs,
			Host:      b.Host,
			Agent:     b.Agent,
			PID:       r.Pid,
			PPID:      r.Ppid,
			Process:   r.Process,
			Container: r.Container,
			Protocol:  r.Protocol,
			Src:       r.Src,
			Sport:     r.Sport,
			Dst:       r.Dst,
			Dport:     r.Dport,
			State:     r.State,
			Attempt:   r.AttemptId,
		}
		var ok bool
		switch r.Type {
		case "connect":
			ok = e.Attempt == "" && e.endpoints()
		case "outcome":
			ok = ID.MatchString(e.Attempt) && (e.State == "ESTABLISHED" || e.State == "CLOSE") && e.endpoints()
		case "exec", "fork", "exit":
			ok = e.Attempt == "" && !e.hasNetworkFields()
		}
		if !ok {
			return Agent{}, nil, ErrInvalid
		}
		out = append(out, e)
	}
	return a, out, nil
}
