# Contributing to Sentinel

Review the [license](LICENSE) and [architecture](docs/architecture/README.md) first. Open an issue describing the behavior and its evidence. For security concerns, follow [private reporting](SECURITY.md).

## Local workflow

1. Install the [toolchains](docs/deployment.md), clone the repository and create a short-lived branch. Run `make build` from the root. The Go generators are pinned locally. Cargo regenerates the sensor bindings at build time.
2. Start `make demo` on loopback. For web iteration, run `npm --prefix frontend run dev` in a second shell. The development server proxies API reads to port 8090. Test privileged actions against the built, same-origin console.
3. Run `make test` before committing. For UI work, install Chromium with `(cd frontend && npx playwright install chromium)` and run `npm --prefix frontend run e2e` with a fresh demo. These tests write policies and acknowledge simulated observations.
4. For transport or persistence changes, run `tests/integration/check.sh` after rebuilding. Reserve local ports 18443 and 19444. For probe changes, run the [host kernel test](docs/agent.md#run-the-sensor-on-the-host-kernel) on a disposable machine and the [Linux guest test](docs/agent.md#reproduce-the-kernel-check) and report the exact kernel and attachment result. Never present a skipped check as a pass.

Use gofmt, rustfmt and Prettier. Update lockfiles only with deliberate dependency changes. Keep generated code, credentials, artifacts and private data out of Git. Use Conventional Commits and describe user-visible effects, tests and remaining gaps. Schema changes must preserve wire tags, explain unknown fields and include compatible producer and consumer tests. Detection changes need trigger and non-trigger examples with investigation guidance.

Use synthetic documentation addresses and local test identities. Never test a sensor against third-party workloads. Include repeatable measurements with performance claims. Verify scanner findings and patch the underlying issue before requesting review.
