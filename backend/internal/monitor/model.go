// Package monitor validates, correlates and projects telemetry for one writer.
package monitor

import (
	"errors"
	"google.golang.org/protobuf/proto"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	v1 "github.com/GhostYT23/Sentinel/backend/gen/v1"
)

const (
	MaxMessage = 1 << 20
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
	ErrConflict    = errors.New("stale rule version")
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

func normalize(b *v1.Batch, now time.Time, retention time.Duration) (Agent, []Event, error) {
	if b == nil || !ID.MatchString(b.Agent) || !ID.MatchString(b.Host) || !printable(b.Version, 64) || len(b.Capabilities) > 32 || b.Queued > b.Capacity || len(b.Events) > 256 || proto.Size(b) > MaxMessage {
		return Agent{}, nil, ErrInvalid
	}
	for _, s := range b.Capabilities {
		if !printable(s, 64) {
			return Agent{}, nil, ErrInvalid
		}
	}
	a := Agent{b.Agent, b.Host, b.Version, append([]string{}, b.Capabilities...), b.Observed, b.Transmitted, b.Dropped, b.Queued, b.Capacity, b.Uptime, true, now.UnixMilli()}
	out := make([]Event, 0, len(b.Events))
	for _, r := range b.Events {
		if r == nil || !ID.MatchString(r.Id) || r.SchemaVersion != 1 || r.TimestampMs <= now.Add(-retention).UnixMilli() || r.TimestampMs > now.Add(time.Minute).UnixMilli() || r.Pid == 0 || !printable(r.Process, 64) || !printable(r.Container, 128) || !printable(r.State, 32) {
			return Agent{}, nil, ErrInvalid
		}
		e := Event{r.Id, r.Type, r.TimestampMs, b.Host, b.Agent, r.Pid, r.Ppid, r.Process, r.Container, r.Protocol, r.Src, r.Sport, r.Dst, r.Dport, r.State}
		switch r.Type {
		case "connect":
			var ok bool
			if e.Dst, ok = address(r.Dst); !ok || r.Protocol != "tcp" || r.Dport == 0 || r.Dport > 65535 || r.Sport > 65535 {
				return Agent{}, nil, ErrInvalid
			}
			if r.Src != "" {
				if e.Src, ok = address(r.Src); !ok {
					return Agent{}, nil, ErrInvalid
				}
			}
		case "exec", "fork", "exit":
			if strings.Join([]string{r.Src, r.Dst, r.Protocol, r.State}, "") != "" || r.Sport != 0 || r.Dport != 0 {
				return Agent{}, nil, ErrInvalid
			}
		default:
			return Agent{}, nil, ErrInvalid
		}
		out = append(out, e)
	}
	return a, out, nil
}
