package monitor

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"unicode/utf8"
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
		{
			ID:             "destination-policy",
			Name:           "Restricted destination",
			Description:    "A TCP connection targeted an address on the watch list.",
			Severity:       "high",
			Enabled:        true,
			Version:        1,
			Kind:           "destination",
			Value:          "203.0.113.42",
			Rationale:      "The default documentation IP illustrates a local deny policy. Replace it with a site-specific address.",
			FalsePositives: "Lab networks can deliberately route documentation addresses.",
			Investigation:  "Check the destination owner, source process and applicable egress policy.",
		},
		{
			ID:             "database-egress",
			Name:           "Unexpected database egress",
			Description:    "A database process initiated a TCP connection.",
			Severity:       "medium",
			Enabled:        true,
			Version:        1,
			Kind:           "process",
			Value:          "postgres",
			Rationale:      "Database workloads often have restricted outbound access.",
			FalsePositives: "Replication, backups and extensions may initiate legitimate connections.",
			Investigation:  "Review configured replicas and compare the endpoint to recent database changes.",
		},
		{
			ID:             "connection-burst",
			Name:           "Connection burst",
			Description:    "A process reached the configured number of TCP attempts in 60 seconds.",
			Severity:       "low",
			Enabled:        true,
			Version:        1,
			Kind:           "burst",
			Value:          "20",
			Rationale:      "A sudden burst can indicate an unhealthy retry loop.",
			FalsePositives: "Traffic peaks and short-lived worker pools commonly produce bursts.",
			Investigation:  "Inspect the destinations and check service errors around this time.",
		},
	}
}

// RuleError tells an administrator which field to correct.
type RuleError string

func (e RuleError) Error() string { return string(e) }

// validate also normalizes a destination address.
func (r *Rule) validate() error {
	if !ID.MatchString(r.ID) || r.ID == "." || r.ID == ".." {
		return RuleError("rule ID must have 1 to 64 letters, digits, dots, dashes or underscores")
	}
	if r.Version >= 1<<31 {
		return RuleError("version is out of range")
	}
	for _, field := range []struct {
		name, text string
		max        int
		multiline  bool
	}{
		{"name", r.Name, 96, false},
		{"description", r.Description, 512, true},
		{"rationale", r.Rationale, 512, true},
		{"false positives", r.FalsePositives, 512, true},
		{"investigation", r.Investigation, 512, true},
	} {
		text := field.text
		if field.multiline {
			text = strings.ReplaceAll(text, "\n", " ")
		}
		switch {
		case strings.TrimSpace(text) == "":
			return RuleError(field.name + " is required")
		case utf8.RuneCountInString(text) > field.max:
			return RuleError(field.name + " must have at most " + strconv.Itoa(field.max) + " characters")
		case !printable(text, len(text)):
			return RuleError(field.name + " contains unsupported characters")
		}
	}
	switch r.Severity {
	case "low", "medium", "high", "critical":
	default:
		return RuleError("severity must be low, medium, high or critical")
	}
	switch r.Kind {
	case "destination":
		ip, ok := address(r.Value)
		if !ok {
			return RuleError("destination must be a single IPv4 or IPv6 address, without a port, range or host name")
		}
		r.Value = ip
	case "process":
		if strings.TrimSpace(r.Value) == "" || !printable(r.Value, 64) {
			return RuleError("process name must have 1 to 64 printable characters")
		}
	case "burst":
		n, err := strconv.Atoi(r.Value)
		if err != nil || n < 2 || n > 500 || strconv.Itoa(n) != r.Value {
			return RuleError("connections must be a whole number from 2 to 500")
		}
	default:
		return RuleError("condition must be destination, process or burst")
	}
	return nil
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
	return Detection{
		ID:        hex.EncodeToString(id[:16]),
		Timestamp: e.Timestamp,
		Status:    "open",
		Rule:      r,
		Event:     e,
	}, true
}
