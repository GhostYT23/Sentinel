package monitor

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRuleValidationNamesTheProblem(t *testing.T) {
	for _, tc := range []struct {
		change func(*Rule)
		want   string // empty when the rule is valid
	}{
		{func(r *Rule) { r.Investigation = "Check the owner.\nThen the egress policy." }, ""},
		{func(r *Rule) { r.Description = strings.Repeat("è", 512) }, ""},
		{func(r *Rule) { r.Value = "2001:db8::1" }, ""},
		{func(r *Rule) { r.ID = "a b" }, "ID"},
		{func(r *Rule) { r.ID = ".." }, "ID"},
		{func(r *Rule) { r.Name = " " }, "name"},
		{func(r *Rule) { r.Name = "two\nlines" }, "name"},
		{func(r *Rule) { r.Name = strings.Repeat("x", 97) }, "96"},
		{func(r *Rule) { r.Description = strings.Repeat("x", 513) }, "512"},
		{func(r *Rule) { r.Rationale = "bell\a" }, "rationale"},
		{func(r *Rule) { r.FalsePositives = "" }, "false positives"},
		{func(r *Rule) { r.Investigation = "bad \xff" }, "investigation"},
		{func(r *Rule) { r.Severity = "urgent" }, "severity"},
		{func(r *Rule) { r.Kind = "port" }, "condition"},
		{func(r *Rule) { r.Version = 1 << 31 }, "version"},
		{func(r *Rule) { r.Value = "203.0.113.0/24" }, "single IPv4 or IPv6 address"},
		{func(r *Rule) { r.Value = "example.org" }, "single IPv4 or IPv6 address"},
		{func(r *Rule) { r.Value = "203.0.113.42:443" }, "single IPv4 or IPv6 address"},
		{func(r *Rule) { r.Kind, r.Value = "process", strings.Repeat("x", 65) }, "64"},
		{func(r *Rule) { r.Kind, r.Value = "burst", "1" }, "from 2 to 500"},
		{func(r *Rule) { r.Kind, r.Value = "burst", "020" }, "from 2 to 500"},
	} {
		r := defaults()[0]
		tc.change(&r)
		err := r.validate()
		if tc.want == "" {
			if err != nil {
				t.Errorf("rejected %+v: %v", r, err)
			}
			continue
		}
		if invalid := RuleError(""); !errors.As(err, &invalid) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("error %v does not mention %q", err, tc.want)
		}
	}
}

func TestSaveTellsDuplicateFromStale(t *testing.T) {
	s, err := Open(context.Background(), &memoryJournal{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	r := defaults()[0]
	r.Version = 0
	if _, err := s.Save(t.Context(), r); err != ErrExists {
		t.Fatal("new rule with a used ID:", err)
	}
	r.Version = 7
	if _, err := s.Save(t.Context(), r); err != ErrConflict {
		t.Fatal("edit of an old version:", err)
	}
}
