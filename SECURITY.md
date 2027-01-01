# Security policy

Security maintenance currently targets main and the latest beta. Use Sentinel only in environments where you have explicit authorization. A host sensor observes system-wide metadata. Do not expose demo administration to another user or to the public internet.

## Report privately

Use the repository's [private vulnerability reporting form](https://github.com/GhostYT23/Sentinel/security/advisories/new) if available. If disabled, contact the owner through a private channel listed on [the maintainer profile](https://github.com/GhostYT23). Otherwise open an issue requesting a private contact method without sharing the finding. Do not publish real telemetry, credentials, signing keys, host identifiers or a working attack.

Include the revision, component, operating system, expected behavior, observed result and a minimal safe reproduction on a disposable Sentinel installation. Describe the affected trust boundary and any mitigations already used. Coordinate public disclosure with the maintainer after remediation.

## Before deployment

Read the [threat model](docs/security/threat-model.md), [audit](docs/security/audit.md) and [operating guide](docs/deployment.md). The lab credentials are temporary. Keep the CA signing key offline, grant the sensor only required capabilities, protect the journal and monitor clock skew, loss counters and unexpected gaps. Rotate affected credentials and restart relevant services if compromise is suspected. Never share unredacted logs in a public issue.
