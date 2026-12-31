package migrations

import (
	"context"
	"github.com/GhostYT23/Sentinel/backend/internal/monitor"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Use a disposable database. This writes uniquely identified sample records.
func TestClickHouseRoundTrip(t *testing.T) {
	url := os.Getenv("SENTINEL_TEST_CLICKHOUSE")
	if url == "" {
		t.Skip("set SENTINEL_TEST_CLICKHOUSE and SENTINEL_TEST_PASSWORD_FILE to enable")
	}
	pw, err := os.ReadFile(os.Getenv("SENTINEL_TEST_PASSWORD_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db, err := Connect(ctx, url, "sentinel", strings.TrimSpace(string(pw)), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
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
