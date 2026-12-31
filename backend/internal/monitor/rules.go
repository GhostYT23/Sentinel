package monitor

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
)

type Rule struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Description    string `json:"description"`
	Severity       string `json:"severity"`
	Enabled        bool   `json:"enabled"`
	Version        uint32 `json:"version"`
	Kind           string `json:"kind"`
	Value          string `json:"value"`
	Rationale      string `json:"rationale"`
	FalsePositives string `json:"falsePositives"`
	Investigation  string `json:"investigation"`
}

type Detection struct {
	ID        string `json:"id"`
	Timestamp int64  `json:"timestamp"`
	Status    string `json:"status"`
	Rule      Rule   `json:"rule"`
	Event     Event  `json:"event"`
}

func defaults() []Rule {
	return []Rule{
		{"destination-policy", "Restricted destination", "A TCP connection targeted an address on the watch list.", "high", true, 1, "destination", "203.0.113.42", "The default documentation IP illustrates a local deny policy. Replace it with a site-specific address.", "Lab networks can deliberately route documentation addresses.", "Check the destination owner, source process and applicable egress policy."},
		{"database-egress", "Unexpected database egress", "A database process initiated a TCP connection.", "medium", true, 1, "process", "postgres", "Database workloads often have restricted outbound access.", "Replication, backups and extensions may initiate legitimate connections.", "Review configured replicas and compare the endpoint to recent database changes."},
		{"connection-burst", "Connection burst", "A process reached the configured number of TCP attempts in 60 seconds.", "low", true, 1, "burst", "20", "A sudden burst can indicate an unhealthy retry loop.", "Traffic peaks and short-lived worker pools commonly produce bursts.", "Inspect the destinations and check service errors around this time."},
	}
}

func (r *Rule) valid() bool {
	if !ID.MatchString(r.ID) || r.ID == "." || r.ID == ".." || !printable(r.Name, 96) || r.Version >= 1<<31 {
		return false
	}
	for _, s := range []string{r.Name, r.Description, r.Rationale, r.FalsePositives, r.Investigation, r.Value} {
		if !printable(s, 512) || strings.TrimSpace(s) == "" {
			return false
		}
	}
	switch r.Severity {
	case "low", "medium", "high", "critical":
	default:
		return false
	}
	switch r.Kind {
	case "destination":
		ip, ok := address(r.Value)
		if ok {
			r.Value = ip
		}
		return ok
	case "process":
		return len(r.Value) <= 64
	case "burst":
		n, err := strconv.Atoi(r.Value)
		return err == nil && n >= 2 && n <= 500 && strconv.Itoa(n) == r.Value
	}
	return false
}

type identity struct {
	agent string
	pid   uint32
}

func (e Event) identity() identity { return identity{e.Agent, e.PID} }
func (e Event) key() string        { return e.Agent + ":" + e.ID }

// Windows are advanced in observation order. Late events can match exact
// predicates but never rewind or inflate the burst counter.
type window []int64

func (w window) advance(ts int64) (window, int) {
	if len(w) > 0 && ts < w[len(w)-1] {
		return w, 0
	}
	for len(w) > 0 && w[0] <= ts-60000 {
		w = w[1:]
	}
	if len(w) == 500 {
		return append(w[1:], ts), 0
	}
	w = append(w, ts)
	return w, len(w)
}

func (r Rule) match(e Event, count int) (Detection, bool) {
	if !r.Enabled || e.Type != "connect" {
		return Detection{}, false
	}
	switch r.Kind {
	case "process":
		if r.Value != e.Process {
			return Detection{}, false
		}
	case "destination":
		if r.Value != e.Dst {
			return Detection{}, false
		}
	case "burst":
		if strconv.Itoa(count) != r.Value {
			return Detection{}, false
		}
	default:
		return Detection{}, false
	}
	id := sha256.Sum256([]byte(e.key() + ":" + r.ID + ":" + strconv.FormatUint(uint64(r.Version), 10)))
	return Detection{hex.EncodeToString(id[:16]), e.Timestamp, "open", r, e}, true
}
