# Independent security review

**Scope.** The review started on the integrated implementation at `c3e6abd` and included the subsequent integration suite, browser tests, CI revision `5759159`, and remediation `a3690e6`. The reviewer had no implementation role before this review. All dynamic checks used local Sentinel components and synthetic test identities. See the [threat model](threat-model.md) for deployment assumptions.

**Assessment.** One medium-severity resource-control issue was confirmed and fixed. No critical or high-severity issue was confirmed in the reviewed scope. This is a bounded engineering review for a single-trust-domain beta. It does not certify production security.

## Verified finding

### SEN-001 · Medium · Public readiness checks could overload the database

| Field | Evidence |
| --- | --- |
| Component | Go dashboard, `GET /api/health`, and the ClickHouse journal |
| Root cause | The handler called the journal before the regular query admission guard. The per-address request rate and two-second deadline did not limit simultaneous database probes across callers. |
| Verification before the patch | A deterministic test held two probes inside a local journal double. A third simultaneous request reached storage, failing with `third simultaneous probe reached storage`. Static review confirmed there was no dedicated concurrency limit. |
| Potential impact | A slow database could receive a growing number of overlapping readiness queries and compete with authenticated ingestion. No production outage or data compromise was observed. |
| Recommendation and applied change | Reserve a small independent budget for readiness checks. [Patch a3690e6](https://github.com/GhostYT23/Sentinel/commit/a3690e66662ac738dc9d46040975f74f667c510c) caps in-flight checks at two per dashboard instance. Excess requests return HTTP 503 with `{"ok":false}` immediately. |
| Regression and disposition | [TestHealthAdmission](../../backend/internal/server/health_test.go) checks the overload status, absence of extra storage calls, completion of admitted calls and subsequent slot reuse. The failing test passed after the patch, including under the Go race detector. **Closed.** |

## Method and evidence

The reviewer traced the schema from the eBPF record through Rust conversion, Protobuf, mTLS, Go validation, detection, SQL persistence and React rendering. Review included the credential script, image context, Compose profiles, CI permissions, dependency manifests, Git history, API documentation and operating instructions. The following results distinguish independently executed checks from test evidence reviewed from integration runs.

| Control | Result |
| --- | --- |
| Authorization and request validation | Reran the Go server and command tests. Anonymous telemetry reads and invalid credentials were rejected. A viewer could read evidence but could neither edit rules nor acknowledge alerts. Tests checked logout invalidation, stale policy versions, cross-origin rejection, malformed queries, unknown JSON fields, oversized bodies and missing server credentials. |
| Transport and identity | Exercised an actual loopback gRPC listener with a temporary Go client and the local lab PKI. Missing client credentials and a server-only certificate both failed to establish usable RPCs. Changing the host or agent ID on the valid client yielded PermissionDenied. The matching client heartbeat succeeded. The committed identity tests also cover expired leaf credentials. |
| Browser data and session handling | Checked live demo headers for no-store, same-origin scripts, disabled framing and MIME sniffing protection. Inspected secure cookie flags and log output. Test credentials did not appear in the sampled JSON responses or application logs. Reviewed a passing Playwright test rendering markup-like telemetry as literal text. React displays telemetry as text, with no raw HTML sink found. |
| Sensor | Reviewed fixed-size metadata capture, tracepoint layout checks, queue and map limits, key permissions, post-attachment capability clearing and shutdown. Reviewed guest logs showing the observed process lifecycle, loopback TCP attempts, zero effective capabilities after attachment and a clean shutdown. |
| Storage and deployment | Checked fixed SQL statements, bound hydration parameters, encoded inserts, query budgets and expiry. Compose isolates the journal, publishes only loopback application ports, drops capabilities and keeps signing keys outside the build context. Reviewed the separate Rust fixture run that restored an alert after restart, acknowledged it as admin and restored the acknowledgment for a viewer. |
| Supply chain | Reviewed checksum-pinned scanner downloads, commit-pinned actions, read-only workflow permissions and disabled checkout credential persistence. Gitleaks 8.30.1 reported no leaks across the 26 local commits scanned, including the patch. Reviewed cargo-audit 0.23.0 output for 153 dependencies and npm audit output for 258 dependencies. Neither reported a vulnerability in those snapshots. |

Run these checks from the repository root with the documented build dependencies and Gitleaks installed.

```sh
make generate
(cd backend && go test -count=1 -v ./internal/server ./cmd/sentinel)
(cd backend && go test -count=1 -race ./internal/server)
gitleaks git --log-opts="--all" --redact
make build
tests/integration/check.sh
```

The integration script requires Docker, the agent toolchain and a Playwright-compatible Chromium. The dedicated loopback negative-certificate exercise was a one-time audit check. The committed integration suite exercises valid mTLS and the unit suite exercises authorization independently.

## Residual risk and untested areas

- The service supports a single trust domain. Both roles can view every host. Shared role secrets identify sessions, not individuals. Configure separate deployments if host-level separation is required.
- A compromised monitored host can misrepresent its own events. The bounded deduplication window and memory-only sensor queue do not guarantee lossless or exactly-once delivery. A compromised CA or database administrator remains outside the trust model.
- The lab uses explicit plaintext database transport on an isolated network. Keep it private and use verified database TLS for remote deployments. Public demo administration would allow changes to simulated state. Keep the demo on loopback.
- The health regression checks admission deterministically. It does not measure large-scale denial-of-service resistance. Extended load, certificate revocation during active sessions, deployment-specific systemd permissions, multiple kernels, backup encryption and recovery after infrastructure failure remain unverified.
- No external targets were tested. Hosted Go vulnerability analysis and runtime-image scanning were still in progress at review time. Consult the [workflow history](https://github.com/GhostYT23/Sentinel/actions/workflows/verify.yml) for the precise revision before publishing. The runtime-image job targets the application image. Independently scan the pinned ClickHouse image before adopting it in a managed environment.
