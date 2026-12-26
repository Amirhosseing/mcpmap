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

The `doctor` self-test starts local dummy MCP/A2A/OAuth/TLS servers on loopback, exercises scope/prober/risk/diff and requires 8/8 rule coverage.

`go test ./...` also validates the inventory JSON Schema (`schemas/mcpmap.inventory.v1.schema.json`) via `internal/schemacheck` and a fresh passive-fixture inventory produced by `cmd/mcpmap` tests. Release tooling lives in `scripts/` (`build-release.sh`, `make-sbom.py`); the SBOM generator is Python stdlib-only and should pass `python -X utf8 -m py_compile scripts/make-sbom.py`.

## Repository layout

| Path | Purpose |
|---|---|
| `cmd/mcpmap/` | CLI, modes, exit codes |
| `internal/scope/` | Authorization scope loading, validation and URL/domain/CIDR guards |
| `internal/discover/` | Passive CT/DNS/fixture discovery and candidate generation |
| `internal/probe/` | Rate limiter, audit JSONL, HTTP client, MCP/A2A/OAuth/TLS probes |
| `internal/inventory/` | Inventory schema, normalization, baseline diff |
| `internal/risk/` | ASM-001…ASM-008 rules |
| `internal/report/` | Text, JSON, Markdown, HTML reports |
| `internal/schemacheck/` | Stdlib JSON Schema validator + published schema tests |
| `internal/selftest/` | Offline doctor self-test |
| `schemas/` | Published JSON Schema (`mcpmap.inventory.v1`) + deterministic example |
| `scripts/` | Release archive builder and CycloneDX SBOM generator (`make-sbom.py`) |
| `examples/` | Offline plan scope + passive fixture |
| `.github/workflows/` | CI, release (SBOM + attest + cosign), CodeQL, Scorecard |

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
- [ ] `schemas/` updated if the inventory format changed.
- [ ] `go run ./cmd/mcpmap doctor` reports `8/8` (or updated rule count), `status: OK`.
- [ ] No-request and scope/redirect safety tests still pass.
- [ ] Docs (README, scope, findings, safety, CHANGELOG) updated.
- [ ] No real scopes, target data, audit logs, credentials or customer information in the PR.

## Community expectations

Be precise and kind. MCPMap exists to make authorized exposure management safer and more measurable; review safety implications before cleverness.
