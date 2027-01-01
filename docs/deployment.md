# Deployment and recovery

## Local console

Use a Linux x86-64 workstation with GNU Make, Go 1.26.12, Node.js 24.22.3 including npm, protoc with proto3 optional support (tested with 32.1), Git and initial network access to the package registries. Run commands from a clone. Go writes the pinned Protobuf plugins to bin. The Makefile runs npm ci on a fresh checkout, then type-checks and builds the React app. Ports default to loopback.

```sh
git clone https://github.com/GhostYT23/Sentinel.git
cd Sentinel
make demo
```

Open http://127.0.0.1:8090. The warning about anonymous access is expected. Stop with Ctrl+C. To use the container runtime, install Docker Engine with Compose v2 and use `make docker-demo` instead. Stop it with `docker compose --profile demo down`. Neither option requires Rust, tracefs or an active database. The image is assembled from a Linux binary and the compiled assets on the build host. Build on Linux.

## Isolated lab

Install OpenSSL and Docker with Compose. For the sensor add Clang 19 with the BPF backend, Rust 1.101.0, Cargo and a C linker. Use a disposable machine or a lab where observation has been authorized. For a fresh lab, run the following commands.

```sh
make lab
curl --cacert .local/pki/ca.crt https://127.0.0.1:8443/api/health
make agent
```

Keep the endpoint on loopback. Use a dedicated test browser profile that trusts the temporary CA for the lab. Open https://127.0.0.1:8443 and enter the generated value from .local/pki/server/viewer.token or admin.token. Transfer it privately. Use viewer for investigation and admin for rule changes and acknowledgments. The HTTPS server requires TLS 1.3. Never turn off certificate verification to resolve trust errors.

The lab certificate identifies node-1 on lab.local, with a localhost server and an IPv4 loopback SAN. Install the binary and agent-only credentials following the [sensor guide](agent.md). Verify preflight under the service identity. Start the service, check the Agents view for a fresh heartbeat, then run a short local command such as `/bin/true` on the monitored host. Filter for true in Event explorer. A host without the required kernel support cannot perform this step. The [QEMU check](agent.md#reproduce-the-kernel-check) is a separate test environment.

| Setting | Default | Scope |
| --- | --- | --- |
| DEMO_PORT | 8090 | Local HTTP demo |
| LAB_PORT | 8443 | HTTPS browser endpoint |
| INGEST_PORT | 9443 | Client-certificate gRPC |
| RETENTION_DAYS | 30 | New telemetry rows, 1–365 |

Pass overrides as environment variables to make. Keep corresponding sensor settings in sync. The real server runs as UID 65532 with a read-only filesystem. ClickHouse runs as UID 101 on an internal network with no published port. Its dedicated user can create, insert and select on the journal. Compose explicitly allows HTTP for this isolated database link. Outside that topology use trusted HTTPS and configure the service directly. On systems without cgroup delegation, rootless Docker may not enforce resource limits. Check Docker diagnostics before relying on them.

### Credentials and persistence

- The one-time lab script refuses to replace an existing PKI. It creates a 90-day CA and 30-day server and client certificates. The private key stays outside the containers. Keep .local private and excluded from backups intended for distribution.
- The server mount is staged under a mode 0700 parent to accommodate rootless UID remapping. Files within the mounted directory are readable by the container user. Only a password hash goes into the generated ClickHouse user definition. Never deploy from a shared writable checkout.
- `make lab-down` stops the lab and retains the journal volume. Recreate with `make lab`. Avoid running two writers against that volume. Back up the journal and keys separately and rehearse recovery on an isolated instance. Treat backups as sensitive even after TTL deletion.
- For rotation, stop the lab, retain a secure backup of the old credentials, provision a new PKI in a separate private directory and replace the old set consistently. Reissue sensor files, update the browser trust store and restart the lab and sensor. The new server process invalidates sessions. Remove obsolete CA trust. For managed deployments use an external issuer and individual machine certificates.

## Troubleshooting

| Observation | Check |
| --- | --- |
| protoc or plugin missing | Run `protoc --version`, then `make generate`. Run build commands in the cloned repository |
| Missing index.html | Run `make web`. The server expects the built dist directory |
| Sensor refuses startup | Run the preflight as the service account. Inspect tracefs access, CAP_BPF, CAP_PERFMON and the [compatibility matrix](agent.md) |
| Agent offline | Verify TLS issuer, SAN, exact agent and host IDs, clock synchronization and the most recent dispatcher log |
| High drop count | Check connection failures, queue saturation and kernel ring pressure before increasing the queue. Increasing memory cannot fix sustained overload |
| Database unready | Inspect `docker compose --profile lab logs --tail=80 clickhouse sentinel` locally. Confirm free space and user grants. Rootless VFS can duplicate large image layers |
| Empty history | Check time range, host filters, retention, projection size and sensor uptime. Restarting a demo resets its scenario |
| Conflict on a rule | Reload the latest version before resubmitting. A concurrent write may have changed it |
| Rate limit | Reduce request frequency and allow the minute window to renew. Users behind one source address share a budget |

Review logs before sharing. Omit tokens, private keys, internal endpoints and sensitive metadata.
