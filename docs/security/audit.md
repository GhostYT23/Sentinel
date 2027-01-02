# Security review

**Scope.** The review started on the integrated implementation at `c3e6abd` and included the subsequent integration suite, browser tests, CI revision `5759159`, and remediation `a3690e6`. This was an internal review by the project, separate from feature work. It was not performed by an external party. All dynamic checks used local Sentinel components and synthetic test identities. See the [threat model](threat-model.md) for deployment assumptions.

**Assessment.** One medium-severity resource-control issue was confirmed and fixed. No critical or high-severity application finding remains open. The [dependency addendum](#dependency-addendum) records the separately reported high-severity scanner alerts and their resolution. This is a bounded engineering review for a single-trust-domain beta. It does not certify production security.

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
- No external targets were tested. The follow-up below records the hosted Go and runtime-image scan results. Consult the [workflow history](https://github.com/GhostYT23/Sentinel/actions/workflows/verify.yml) for the precise revision before publishing. The runtime-image job targets the application image. Independently scan the pinned ClickHouse image before adopting it in a managed environment.

## Dependency addendum

**SEN-002 · High dependency alerts · Closed.** [Verify run 53191298098](https://github.com/GhostYT23/Sentinel/actions/runs/53191298098) on `3958b0f` failed two independent controls. The Go dependency graph selected `golang.org/x/net` v0.60.0, which was also present in the application image.

| Evidence | Interpretation |
| --- | --- |
| govulncheck flagged [GO-2026-7052](https://pkg.go.dev/vuln/GO-2026-7052) and identified v0.64.0 as fixed | The static call graph included affected code. |
| Trivy reported CVE-2026-78661 and CVE-2026-97044 at high severity in the Go binary | The packaged module version was associated with denial-of-service advisories. Trivy listed fixes in v0.62.0 and v0.64.0 respectively. |

These reports establish dependency exposure. They do not establish three distinct application defects or demonstrate an outage in Sentinel. The review did not attempt to induce service failure.

**Remediation and verification.** The recommended upgrade was applied in [acfc48f](https://github.com/GhostYT23/Sentinel/commit/acfc48f2661549c8048ece6a748b4e87bfa40257). Review of the module manifest and checksums confirmed x/net v0.64.0, x/sys v0.50.0 and x/text v0.44.0. The scanner configuration and severity threshold remained unchanged. [Verify run 53191691274](https://github.com/GhostYT23/Sentinel/actions/runs/53191691274) on descendant `3f3052a` passed all four jobs. govulncheck reported no vulnerabilities and Trivy reported zero high or critical findings for `bin/sentinel`. Go vet, race tests, authenticated ingestion, acknowledgment recovery, and Git history scanning also passed. These results cover the tested revision and advisory databases available during that run.
