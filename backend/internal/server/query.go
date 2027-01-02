package server

import (
	"github.com/GhostYT23/Sentinel/backend/internal/monitor"
	"net/url"
	"strconv"
	"time"
	"unicode"
	"unicode/utf8"
)

func parse(raw string, now time.Time) (monitor.Query, bool) {
	v, err := url.ParseQuery(raw)
	q := monitor.Query{Until: now.UnixMilli(), Limit: 100}
	if err != nil {
		return q, false
	}
	for k, vals := range v {
		if len(vals) != 1 || len(vals[0]) > 256 || !utf8.ValidString(vals[0]) {
			return q, false
		}
		s := vals[0]
		for _, c := range s {
			if !unicode.IsPrint(c) {
				return q, false
			}
		}
		switch k {
		case "since", "until", "limit", "offset", "pid":
			n, err := strconv.ParseUint(s, 10, 53)
			if err != nil {
				return q, false
			}
			switch k {
			case "since":
				q.Since = int64(n)
			case "until":
				q.Until = int64(n)
			case "limit":
				if n < 1 || n > 500 {
					return q, false
				}
				q.Limit = int(n)
			case "offset":
				if n > 1_000_000 {
					return q, false
				}
				q.Offset = int(n)
			case "pid":
				if n < 1 || n > 1<<32-1 {
					return q, false
				}
				q.PID = uint32(n)
			}
		case "q":
			q.Q = s
		case "host":
			q.Host = s
		case "container":
			q.Container = s
		case "process":
			q.Process = s
		case "type":
			switch s {
			case "connect", "exec", "fork", "exit", "outcome":
				q.Type = s
			default:
				return q, false
			}
		case "status":
			if s != "open" && s != "acknowledged" {
				return q, false
			}
			q.Status = s
		case "outcome":
			switch s {
			case "established", "closed", "pending":
				q.Outcome = s
			default:
				return q, false
			}
		case "severity":
			switch s {
			case "low", "medium", "high", "critical":
				q.Severity = s
			default:
				return q, false
			}
		case "sort":
			if s != "asc" && s != "desc" {
				return q, false
			}
			q.Asc = s == "asc"
		default:
			return q, false
		}
	}
	return q, q.Since <= q.Until
}
