package migrations

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/GhostYT23/Sentinel/backend/internal/monitor"
)

// Use a disposable database. These tests write uniquely identified sample records.
func connect(t *testing.T) *DB {
	t.Helper()
	url := os.Getenv("SENTINEL_TEST_CLICKHOUSE")
	if url == "" {
		t.Skip("set SENTINEL_TEST_CLICKHOUSE and SENTINEL_TEST_PASSWORD_FILE to enable")
	}
	pw, err := os.ReadFile(os.Getenv("SENTINEL_TEST_PASSWORD_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := Connect(t.Context(), url, "sentinel", strings.TrimSpace(string(pw)), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestClickHouseRoundTrip(t *testing.T) {
	ctx := t.Context()
	db := connect(t)
	id := strconv.FormatInt(time.Now().UnixNano(), 10)
	event := monitor.Event{Agent: "test", ID: id, Host: "db", Type: "exec", Timestamp: time.Now().UnixMilli(), Process: "quoted'\""}
	d := monitor.Detection{ID: id, Timestamp: event.Timestamp, Status: "open", Event: event}
	if err := db.Append(ctx, monitor.Change{Events: []monitor.Event{event}, Detections: []monitor.Detection{d}}); err != nil {
		t.Fatal(err)
	}
	d.Status = "acknowledged"
	if err := db.Append(ctx, monitor.Change{Detections: []monitor.Detection{d}}); err != nil {
		t.Fatal(err)
	}
	c, err := db.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Events) == 0 || len(c.Detections) == 0 || c.Events[len(c.Events)-1] != event || c.Detections[len(c.Detections)-1] != d {
		t.Fatal("latest revisions missing")
	}
}

// A restart must read a journal far larger than the query memory budget.
func TestLoadLargeJournal(t *testing.T) {
	ctx := t.Context()
	db := connect(t)
	base := uint64(time.Now().UnixNano())
	// Payloads larger than real ones, stored in an order unlike their revisions.
	// Batches keep each insert well within the query time limit on a slow machine.
	const rows, batch = 1_000_000, 100_000
	fill := func(kind, id, payload string) {
		t.Helper()
		for first := 0; first < rows; first += batch {
			err := db.query(ctx, fmt.Sprintf(`INSERT INTO sentinel_v1
 (kind, id, timestamp_ms, host, event_type, payload, revision, expires)
 SELECT '%s', %s, toUnixTimestamp64Milli(now64(3)) - cityHash64(number) %% 3600000, 'load', '',
  %s, %d + number, toUnixTimestamp(now()) + 3600 FROM numbers(%d, %d)
 SETTINGS max_block_size=20000, min_insert_block_size_rows=20000, min_insert_block_size_bytes=0`, kind, id, payload, base, first, batch), nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	pad := `hex(randomString(300))`
	fill("event", "concat('load:', toString(number))",
		`concat('{"agent":"load","id":"', toString(number), '","process":"', `+pad+`, '"}')`)
	fill("agent", "concat('load-', toString(number % 3))",
		`concat('{"agent":"load-', toString(number % 3), '","uptime":', toString(number), ',"version":"', `+pad+`, '"}')`)

	c, err := db.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Events) != monitor.MaxEvents {
		t.Fatalf("loaded %d events", len(c.Events))
	}
	for i, e := range c.Events {
		if want := strconv.Itoa(rows - monitor.MaxEvents + i); e.ID != want {
			t.Fatalf("event %d is %s, want %s", i, e.ID, want)
		}
	}
	uptime := map[string]uint64{}
	for _, a := range c.Agents {
		uptime[a.Agent] = a.Uptime
	}
	for i := range 3 {
		if got := uptime[fmt.Sprint("load-", (rows-3+i)%3)]; got != uint64(rows-3+i) {
			t.Fatalf("stale heartbeat %d in %v", got, uptime)
		}
	}
}
