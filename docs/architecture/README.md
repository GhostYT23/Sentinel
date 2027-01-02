# System design

Sentinel is a single-writer service with independently deployed host sensors. A dashboard can be absent while the service ingests telemetry. All agents within one deployment share one administrative domain.

```mermaid
flowchart LR
  subgraph Host["Authorized Linux host"]
    T["sched and sock tracepoints"] --> R["4 MiB ring"]
    R --> A["Aya sensor"]
    A --> Q["Bounded event queue"]
  end
  subgraph Service["One Go process"]
    G["gRPC identity check"] --> V["Normalize and deduplicate"]
    V --> D["Evaluate current rules"]
    D --> J["Append change"]
    P["Bounded read model"] --> H["HTTPS queries and SSE"]
    H -->|Admin writes| J
  end
  Q -->|mTLS Publish| G
  J --> C[("ClickHouse")]
  C -->|Commit or startup replay| P
  H <--> B["React console"]
```

Only the initial replay reads rows back from ClickHouse. For each successful online insert, the service applies the same change to the read model. An SSE notification tells the browser to refresh active queries. There is no cross-origin browser API and the browser holds no database or agent keys.

## One observation

1. A process initiates TCP. The kernel tracepoint records SYN_SENT in the initiating task's context. The sensor uses the task group ID, reads fixed-width addresses and a bounded comm, and records the cgroup ID. It never follows pointers into user memory. The record is also kept under the socket address, and the next ESTABLISHED or CLOSE of that socket emits an outcome with the same identity.
2. Rust reads the ring asynchronously. It validates the 88-byte record, converts a boot clock sample into an estimated UTC timestamp and assigns an ID: a UUID, except for a TCP attempt, whose ID combines a per-run session, the attempt time and the PID. A container label comes from the operator mapping or, failing that, from the cgroup v2 directory tree. A creator comes from an earlier fork, when available. See the [event matrix](../agent.md).
3. The sender drains up to 256 records into one [v1 batch](../../proto/sentinel.proto). The peer certificate pins the agent ID and host. Each record must pass validation. Empty batches update inventory.
4. The service admits a bounded number of RPCs, then serializes mutations. The rule engine snapshots policy values and evidence. Exact destinations are parsed as IP literals without a resolver. A burst counts observations for one agent and PID in a sliding minute. A late observation can trigger an exact match but cannot rewind the burst clock.
5. The journal stores normalized events, heartbeat metadata and detections in one insert. Only after the insert succeeds does the service expose the change, notify readers and return a receipt. Acknowledgment appends a new detection revision. Startup restores recorded outcomes without rerunning older events against new rules.
6. The console displays a time window over the bounded projection. The graph counts observed attempts and dashes a path none of whose settled attempts was established. A path is not proof of a security incident.

## Identity and time

The tuple of agent ID and event ID is the replay key. The server orders revisions independently of event timestamps. Clock steps can reorder observations. Use synchronized clocks. A host and PID pair identifies a row in the process explorer, not a durable process instance. A PID may be reused. Parent links are available only on some events. The topology uses submitted process and container metadata, and does not infer a remote workload from its IP address.

Keep existing Protobuf field numbers and wire types stable. Add optional fields, reserve removed tags, regenerate both languages and test old and new fixtures. Changing a required interpretation needs a new package version and a transition period. A new event type must be explicitly supported by validation and both clients.

## Failures and scaling

| Boundary | Behavior | Operational consequence |
| --- | --- | --- |
| Missing kernel facility | Abort before announcing readiness | Inspect preflight and kernel policy |
| Ring or queue full | Discard and count | Check observed, transmitted, queued and dropped counters together |
| Transient RPC or database failure | Preserve in-flight IDs and back off | Extended outages can exceed memory buffers |
| Ambiguous database response | An insert may have succeeded | The bounded replay window absorbs recent duplicates. Historical rows can repeat |
| API unavailable | Query error and stream reconnect | Reconnection refreshes active queries |
| Restart | Replay latest revisions, invalidate sessions | One writer only. Run large-scale recovery tests before expanding retention |

The initial service has no broker or permanent sensor spool. A high-rate deployment would need durable partitions, an idempotency policy spanning retention, cheaper recovery checkpoints, and a query tier for historical data. See [operating limits](../backend.md), [trust boundaries](../security/threat-model.md) and [decisions](../adr/README.md).
