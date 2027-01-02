// Package migrations owns the ClickHouse schema and durable journal adapter.
// Inserting the complete mutation into one unpartitioned block avoids a crash
// window between evidence, policy observations and the matching heartbeat.
package migrations

import (
	"bytes"
	"cmp"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/GhostYT23/Sentinel/backend/internal/monitor"
)

//go:embed 001_journal.sql
var schema string

type DB struct {
	endpoint, user, password string
	retention                time.Duration
	client                   *http.Client
	revision                 uint64
}

func Connect(ctx context.Context, endpoint, user, password string, retention time.Duration) (*DB, error) {
	u, err := url.Parse(endpoint)
	if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") || user == "" || password == "" {
		return nil, errors.New("invalid database configuration")
	}
	db := &DB{endpoint: endpoint, user: user, password: password, retention: retention, client: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if err := db.query(ctx, schema, nil, nil, nil); err != nil {
		return nil, fmt.Errorf("apply migration 001: %w", err)
	}
	return db, nil
}

func (db *DB) query(ctx context.Context, sql string, args url.Values, data io.Reader, consume func(io.Reader) error) error {
	if args == nil {
		args = url.Values{}
	}
	args.Set("query", sql)
	args.Set("wait_end_of_query", "1")
	args.Set("max_threads", "2")
	args.Set("max_execution_time", "8")
	args.Set("max_memory_usage", "268435456")
	req, err := http.NewRequestWithContext(ctx, "POST", db.endpoint+"?"+args.Encode(), data)
	if err != nil {
		return monitor.ErrUnavailable
	}
	req.SetBasicAuth(db.user, db.password)
	resp, err := db.client.Do(req)
	if err != nil {
		return monitor.ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-ClickHouse-Exception-Code") != "" {
		return fmt.Errorf("database status %d", resp.StatusCode)
	}
	if consume != nil {
		return consume(resp.Body)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	return err
}
func (db *DB) Ping(ctx context.Context) error { return db.query(ctx, "SELECT 1", nil, nil, nil) }

type record struct {
	Kind      string `json:"kind"`
	ID        string `json:"id"`
	Timestamp int64  `json:"timestamp_ms"`
	Host      string `json:"host"`
	Type      string `json:"event_type"`
	Payload   string `json:"payload"`
	Revision  uint64 `json:"revision"`
	Expires   int64  `json:"expires"`
}

func (db *DB) Append(ctx context.Context, c monitor.Change) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	db.revision = max(db.revision, uint64(time.Now().UnixNano()))
	add := func(kind, id string, ts int64, host, typ string, value any) error {
		raw, err := json.Marshal(value)
		if err != nil {
			return err
		}
		expires := time.UnixMilli(ts).Add(db.retention).Unix()
		if kind == "rule" {
			expires = 4294967295
		}
		db.revision++
		return enc.Encode(record{kind, id, ts, host, typ, string(raw), db.revision, expires})
	}
	for _, a := range c.Agents {
		if err := add("agent", a.Agent, a.LastSeen, a.Host, "", a); err != nil {
			return err
		}
	}
	for _, e := range c.Events {
		if err := add("event", e.Agent+":"+e.ID, e.Timestamp, e.Host, e.Type, e); err != nil {
			return err
		}
	}
	for _, d := range c.Detections {
		if err := add("detection", d.ID, d.Timestamp, d.Event.Host, d.Event.Type, d); err != nil {
			return err
		}
	}
	for _, r := range c.Rules {
		if err := add("rule", r.ID, time.Now().UnixMilli(), "", "", r); err != nil {
			return err
		}
	}
	return db.query(ctx, "INSERT INTO sentinel_v1 FORMAT JSONEachRow", nil, &buf, nil)
}

// Restart queries must stay within the memory budget whatever the size of the
// journal. They never sort payloads: read orders the rows it receives.

// latest returns the newest revision of each key. Agents and rules have few keys
// and a revision for every heartbeat or edit.
const latest = `SELECT p AS payload, r AS revision FROM (
 SELECT argMax(payload, revision) AS p, max(revision) AS r FROM sentinel_v1
 WHERE kind={kind:String} AND expires>now() AND timestamp_ms>{cutoff:Int64}
 GROUP BY id
) ORDER BY r DESC LIMIT {limit:UInt32}
SETTINGS output_format_json_quote_64bit_integers=0 FORMAT JSONEachRow`

// recent returns the newest revision of the most recently written keys. Events and
// detections have many keys with at most a few revisions: a retry or an
// acknowledgment. Each step narrows the next. The innermost reads numbers only and
// allows two revisions per key, the middle one adds keys, the last one payloads.
const recent = `SELECT payload, revision FROM sentinel_v1
WHERE kind={kind:String} AND revision IN (
 SELECT revision FROM sentinel_v1
 WHERE kind={kind:String} AND expires>now() AND timestamp_ms>{cutoff:Int64} AND revision>=(
  SELECT min(revision) FROM (
   SELECT revision FROM sentinel_v1
   WHERE kind={kind:String} AND expires>now() AND timestamp_ms>{cutoff:Int64}
   ORDER BY revision DESC LIMIT {scan:UInt32}))
 ORDER BY revision DESC LIMIT 1 BY id LIMIT {limit:UInt32}
) SETTINGS output_format_json_quote_64bit_integers=0 FORMAT JSONEachRow`

func read[T any](db *DB, ctx context.Context, sql, kind string, limit int, out *[]T) error {
	cutoff := time.Now().Add(-db.retention).UnixMilli()
	if kind == "rule" {
		cutoff = 0
	}
	args := url.Values{
		"param_kind":   {kind},
		"param_limit":  {strconv.Itoa(limit)},
		"param_scan":   {strconv.Itoa(2 * limit)},
		"param_cutoff": {strconv.FormatInt(cutoff, 10)},
	}
	var rows []record
	err := db.query(ctx, sql, args, nil, func(r io.Reader) error {
		dec := json.NewDecoder(r)
		for {
			var rec record
			if err := dec.Decode(&rec); err != nil {
				if err == io.EOF {
					return nil
				}
				return err
			}
			rows = append(rows, rec)
		}
	})
	if err != nil {
		return err
	}
	slices.SortFunc(rows, func(a, b record) int { return cmp.Compare(a.Revision, b.Revision) })
	for _, rec := range rows {
		var v T
		if err := json.Unmarshal([]byte(rec.Payload), &v); err != nil {
			return err
		}
		db.revision = max(db.revision, rec.Revision)
		*out = append(*out, v)
	}
	return nil
}
func (db *DB) Load(ctx context.Context) (monitor.Change, error) {
	var c monitor.Change
	if err := read(db, ctx, latest, "agent", monitor.MaxAgents, &c.Agents); err != nil {
		return c, err
	}
	if err := read(db, ctx, latest, "rule", monitor.MaxRules, &c.Rules); err != nil {
		return c, err
	}
	if err := read(db, ctx, recent, "event", monitor.MaxEvents, &c.Events); err != nil {
		return c, err
	}
	return c, read(db, ctx, recent, "detection", monitor.MaxAlerts, &c.Detections)
}
