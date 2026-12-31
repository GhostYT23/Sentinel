package demo_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	v1 "github.com/GhostYT23/Sentinel/backend/gen/v1"
	"github.com/GhostYT23/Sentinel/backend/internal/monitor"
)

// Isolate validation, window maintenance, rule evaluation and ring updates.
// Exclude RPC, journal I/O and data generation. Maintain steady-state occupancy.
func BenchmarkPublish(b *testing.B) {
	now := time.Now()
	state, _ := monitor.Open(context.Background(), nil, time.Hour)
	const batchSize = 128
	batches := make([]*v1.Batch, 512)
	for i := range batches {
		batch := &v1.Batch{Agent: "bench", Host: "bench.local"}
		for j := range batchSize {
			batch.Events = append(batch.Events, &v1.Event{Id: fmt.Sprintf("%d-%d", i, j), SchemaVersion: 1, Type: "connect", TimestampMs: now.UnixMilli(), Pid: uint32(j + 1), Process: "worker", Protocol: "tcp", Dst: "192.0.2.1", Dport: 443})
		}
		batches[i] = batch
	}
	push := func(i int) {
		if n, err := state.Publish(context.Background(), batches[i%len(batches)], now); err != nil || n != batchSize {
			b.Fatal(n, err)
		}
	}
	for i := range batches {
		push(i)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		push(i)
	}
	b.ReportMetric(float64(b.N)*batchSize/b.Elapsed().Seconds(), "events/s")
}
