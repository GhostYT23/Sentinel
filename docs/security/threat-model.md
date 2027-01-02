# Threat model

Protect the integrity of evidence, availability of monitoring, confidentiality of operational metadata and authority to change policy. The deployment owner controls the host, signing authority, server, container runtime and private storage network. Operators must be authorized to observe every workload in the deployment. Browser viewers, monitored processes and telemetry contents are untrusted.

| Boundary | Threat | Implemented control | Residual risk and owner action |
| --- | --- | --- | --- |
| Process to kernel probe | Untrusted names, event floods, accidental payload capture | Fixed metadata record, bounded ring, drop counter, no argv or payload reads | A compromised kernel can hide events. Investigate losses and protect the kernel |
| Cgroup tree to sensor | A delegated user names a cgroup after a container to mislabel its own events | Exact runtime name forms, host and agent identity unaffected, no symlinks, bounded scans | Container IDs are a hint for investigation. Restrict cgroup delegation where they matter |
| Probe to sensor | Wrong layout, excess authority | Architecture, kernel, tracefs and capability checks, verifier, capability drop | Protect installed binaries, maps and pre-attachment configuration |
| Sensor to service | Impersonation, replay, resource pressure | Server certificate validation, client CA and exact CN and DNS SAN match, size, admission and time limits | A compromised agent can lie about its own host. Rotate the key and issuer when necessary |
| Service to database | Injection, theft, unauthorized reads | Static SQL and bound values, JSONEachRow encoding, private network, scoped grants | Lab link uses opt-in HTTP. Use verified TLS outside the isolated lab. Encrypt disks and backups |
| Browser to API | Unauthorized changes, script execution, CSRF | One-hour Secure HttpOnly SameSite cookie, role checks, same-origin checks, React text rendering, CSP, input limits | Users of either role can read every host. No per-tenant isolation or individual attribution |
| Administration | Stale policy update, deletion of evidence | Version check, append revisions, structured session and action logs | Shared role secrets and a trusted database operator. Forward logs to separate protected storage |
| Containers | Accidental exposure or host access | Loopback ports, private database network, non-root identities, dropped capabilities, no sensor privileges | Host administrators can read mounted credentials. Do not mount the CA signing key |
| Supply chain | Dependency drift or compromised CI | Lockfiles, pinned actions and build tools, read-only workflow permissions, scans | Review updates, transitive licenses and scanner availability. A clean scan does not establish safety |

## Operating assumptions

The demo is isolated from ingestion and storage. Anyone who can reach it can administer simulated data. Do not forward its port or connect it to real telemetry. The lab CA is temporary and should never become a general trust anchor. Keep signing keys offline in a managed deployment. Replace role tokens and restart the service to invalidate sessions. Protect the server directory, restrict access to logs and monitor disk usage and time synchronization. Avoid shared reverse proxies unless you have tested rate limits, origin validation, TLS termination and SSE forwarding.

There is no claim of tamper resistance against host root, a compromised signing authority or the database administrator. An unavailable sensor can miss events and replay protection is bounded. Review the [audit](audit.md) before deployment.
