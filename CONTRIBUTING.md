# Contributing to MCPMap

Thanks for helping improve safe, authorized external attack surface discovery for MCP and A2A endpoints.

## Safety invariants (non-negotiable)

Every contribution must preserve these properties:

- No feature that bypasses scope validation, authorization metadata, expiry or rate/budget limits.
- No active probing without double opt-in (`active_probing: true` in scope **and** `--active`, and not `--plan-only`).
- No `tools/call`, no MCP tool execution, no exploitation, no credential attacks, no auth bypass, no fuzzing, no CIDR/port sweeping.
- No request may leave `allowed_domains`/`allowed_cidrs`; redirects must be re-validated and blocked when out of scope.
- Every active HTTP request must be logged to the JSONL audit log; limit refusals must be audited.
- Tests must use local `httptest` servers or offline fixtures only. **No tests or CI jobs may contact public internet targets, CT APIs or real customer assets.**
- Reports/HTML must auto-escape untrusted fields.
- Never commit real scope files, target lists, audit logs, inventories, credentials or customer data.

PRs that weaken these invariants will be rejected.

## Development setup

Requires Go 1.27.5+. The only runtime dependency is `gopkg.in/yaml.v3`.

```sh
git clone https://github.com/Amirhosseing/mcpmap.git
cd mcpmap

go test ./...
go vet ./...
go run ./cmd/mcpmap doctor
```

The `doctor` self-test starts local dummy MCP/A2A/OAuth/TLS servers on loopback, exercises scope/prober/risk/diff and requires 10/10 rule coverage.

`go test ./...` also validates the inventory JSON Schema (`schemas/mcpmap.inventory.v1.schema.json`) via `internal/schemacheck`, a fresh passive-fixture inventory produced by `cmd/mcpmap` tests, an imported inventory and an active-scan inventory with a TLS chain. Release tooling lives in `scripts/` (`build-release.sh`, `make-sbom.py`); the SBOM generator is Python stdlib-only and should pass `python -X utf8 -m py_compile scripts/make-sbom.py`.

The baseline-diff GitHub Action runner lives in `scripts/action/diff.mjs` (Node 20+, zero npm dependencies). Its local integration test uses only loopback servers (mock GitHub API + mock webhook) and a locally built binary:

```sh
go build -o bin/mcpmap ./cmd/mcpmap
python -X utf8 scripts/action/test-action.py bin/mcpmap
```

CI runs the same test in the `action-test` job. `python -X utf8 -m py_compile scripts/action/test-action.py` and `node --check scripts/action/diff.mjs` should pass.

## Repository layout

| Path | Purpose |
|---|---|
| `cmd/mcpmap/` | CLI, modes, exit codes (`import.go`, `workspace.go` for the v0.6 commands) |
| `internal/scope/` | Authorization scope loading, validation and URL/domain/CIDR guards |
| `internal/discover/` | Passive CT/DNS/fixture discovery, bounded TTL CT cache (`ctcache.go`) and candidate generation |
| `internal/importer/` | Offline Shodan/Censys/CT JSON export parsers (bounded, no network) |
| `internal/probe/` | Rate limiter, audit JSONL, HTTP client, MCP/A2A/OAuth probes, TLS chain analysis (`tls.go`) |
| `internal/inventory/` | Inventory schema, normalization, baseline diff, TLS helper types (`tls.go`) |
| `internal/risk/` | ASM-001…ASM-010 rules |
| `internal/workspace/` | Multi-engagement workspace index, confinement, status |
| `internal/report/` | Text, JSON, Markdown, HTML reports |
| `internal/schemacheck/` | Stdlib JSON Schema validator + published schema tests |
| `internal/selftest/` | Offline doctor self-test |
| `schemas/` | Published JSON Schema (`mcpmap.inventory.v1`) + deterministic example |
| `action.yml` | Composite GitHub Action: scheduled baseline diff with optional Slack/webhook |
| `scripts/` | Release archive builder, SBOM generator, packaging updater, `action/diff.mjs`, `action/test-action.py` |
| `examples/` | Offline plan scope + passive fixture + synthetic `shodan-export.json`, `censys-export.json`, `ct-import.json` |
| `docs/` | scope, safety, findings, tls-analysis, workspace, audit-log |
| `.github/workflows/` | CI (incl. `action-test`), release (SBOM + attest + cosign), CodeQL, Scorecard, scheduled-diff |

## Adding a probe

1. Add the probe in `internal/probe/`, using `p.do` for every request so scope, limiter and audit are enforced.
2. Never send `tools/call` or any state-changing request. Only read-only JSON-RPC methods fixed in code.
3. Bound response reads (respect `max_response_bytes`), timeouts and parsed list sizes (see `maxTools = 200`).
4. Record only parsed metadata, not raw response bodies, in inventory.
5. Add a unit test with an `httptest` server (including auth/404/limit behavior).
6. Add/update risk rules, `docs/findings.md`, README and counts in tests.
7. If adding a scope option, update `internal/scope/scope.go`, `docs/scope.md`, `init-scope` template and validation tests.

## Adding a risk rule

1. Add a `Rule` to `rules` in `internal/risk/risk.go` with the next `ASM-0NN` ID, severity, description, recommendation and tags.
2. Implement detection in `Analyze` using inventory observations/diff only (no network).
3. Add specific positive and benign tests in `internal/risk/risk_test.go`.
4. Update `internal/selftest/selftest.go` so the rule fires in doctor's self-test (and update doctor expected counts in `cmd/mcpmap/main_test.go`).
5. Update `docs/findings.md`, README findings table and `CHANGELOG.md`.

## Modifying active scanning

- Keep the double opt-in gate in `cmdScan` (`activeRequested := sc.ActiveProbing && *active && !*planOnly`).
- Any new request path must go through `Prober.do` (scope check, limiter, audit).
- Add a test asserting **no requests** are sent in plan/passive mode or with an unauthorized/expired scope.
- Add a test asserting out-of-scope redirects are blocked and out-of-scope candidates are never contacted.

## Passive imports, CT cache, TLS chain, action and workspace

- **Imports** (`internal/importer`): stay offline and bounded. Never add a Shodan/Censys/CT API client; new export shapes must be parsed from local files, size- and record-capped, validated with Go `encoding/json` only, and every host must pass `sc.HostAllowed` before it becomes a candidate. Imported records are `candidate` assets only and must never be resolved via DNS or probed in passive/plan mode.
- **CT cache** (`internal/discover/ctcache.go`): keep it bounded (`--ct-cache-max`), TTL-limited, size-capped on read, atomic on write, and tolerant of corrupt files (warn and ignore, never fail the scan). Only names at or below the queried seed may be cached.
- **TLS chain analysis** (`internal/probe/tls.go`, `internal/inventory/tls.go`): observational only — never enable TLS verification changes on the probe transport, never store raw DER, cap the parsed chain (`maxPresentedChainCerts`), and keep new inventory fields optional so v1 stays backwards compatible. Update `schemas/mcpmap.inventory.v1.schema.json`, `internal/schemacheck` tests, `docs/tls-analysis.md` and `docs/findings.md`.
- **Action** (`action.yml`, `scripts/action/diff.mjs`): keep it dependency-free (Node 20+ stdlib), passive by default (`mode: plan`), fail closed on invalid/unauthorized scopes, bound webhook retries and download sizes, and make `dry-run` post nothing. Add scenarios to `scripts/action/test-action.py`; tests must use loopback mock servers only.
- **Workspace** (`internal/workspace`): every path in `workspace.json` must be confined to the workspace directory (including symlinks), engagement names validated, key material never copied, and commands must stay read-only with respect to targets (no network).

## Code style

- `gofmt -w cmd internal`, `go vet ./...`, `go test ./...`.
- Deterministic output: sorted candidates/assets/findings/hosts; no timestamps in diffs; use `--now` for tests.
- Avoid third-party dependencies unless clearly justified.
- Conventional commits encouraged: `feat(probe):`, `feat(scope):`, `fix(discover):`, `docs:`, `test:`, `ci:`.

## Tests and fixtures

- Only synthetic data: reserved `.test`/`.example` domains, documentation IPs (`203.0.113.0/24`), local loopback servers in tests.
- Passive fixture tests must set `passive.ct: false`, `passive.dns: false` or provide `--passive-fixture`.
- CLI tests must pass `--now` for deterministic timestamps and explicit temp audit/inventory paths.
- Inventory format changes must update `schemas/mcpmap.inventory.v1.schema.json` (and its example/test assertions); schema tests are part of `go test ./...`.
- Release workflow changes must keep actions pinned to verified commit SHAs; SBOM generation is stdlib-only Python (`scripts/make-sbom.py`).

## Pull request checklist

- [ ] `go test ./...` passes (includes inventory JSON Schema validation).
- [ ] `go vet ./...` passes.
- [ ] `python -X utf8 -m py_compile scripts/make-sbom.py` passes when release scripts change.
- [ ] `python -X utf8 scripts/action/test-action.py bin/mcpmap` passes when the action or runner changes; `node --check scripts/action/diff.mjs` passes.
- [ ] `schemas/` updated if the inventory format changed.
- [ ] `go run ./cmd/mcpmap doctor` reports `10/10` (or updated rule count), `status: OK`.
- [ ] No-request and scope/redirect safety tests still pass.
- [ ] Docs (README, scope, findings, safety, tls-analysis, workspace, CHANGELOG) updated.
- [ ] No real scopes, target data, audit logs, credentials, real Shodan/Censys exports or customer information in the PR.

## Community expectations

Be precise and kind. MCPMap exists to make authorized exposure management safer and more measurable; review safety implications before cleverness.
