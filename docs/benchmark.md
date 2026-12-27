# Benchmark and evidence

This page records **reproducible** measurements of MCPMap on its own synthetic
fixtures. Numbers below were produced on 2026-12-27 on the development
workstation (Windows, `amd64`), from a local build of `main` at the `v0.6.0`
release commit. They are indicative, not a service-level guarantee. No
external targets, Shodan/Censys APIs or CT providers were contacted.

## 1. Build and self-test

```sh
go build -o bin/mcpmap ./cmd/mcpmap        # use bin/mcpmap.exe on Windows
./bin/mcpmap version
./bin/mcpmap doctor
```

Observed (`mcpmap doctor`, local loopback dummy servers only):

| Metric | Value |
|---|---:|
| Requests to local dummy servers | 5 |
| Assets probed/observed | 8 |
| Findings | 11 |
| Rule coverage on self-test | 10/10 |
| Wall time (cold, single run) | ~150 ms |

The self-test fires `ASM-001` … `ASM-010` at least once each; `ASM-005` fires
twice (self-signed dummy TLS server + synthetic expired/expiring observation)
and `ASM-009`/`ASM-010` fire once each on synthetic TLS observations (weak
RSA-1024/SHA-1 chain and an expiring certificate).

## 2. Offline passive plan (fixture, imports, CT cache)

```sh
# plain fixture plan
./bin/mcpmap plan --scope examples/plan-scope.yaml \
  --passive-fixture examples/passive-fixture.json \
  --out json --output plan.json --fail-on none --now 2026-12-27T00:00:00Z

# fixture + synthetic Shodan/Censys/CT imports + CT cache (no network)
./bin/mcpmap plan --scope examples/plan-scope.yaml \
  --passive-fixture examples/passive-fixture.json \
  --shodan examples/shodan-export.json --censys examples/censys-export.json \
  --ct-json examples/ct-import.json --ct-cache ct-cache.json --offline \
  --out json --output plan-imports.json --fail-on none --now 2026-12-27T00:00:00Z
```

Observed results:

| Run | Hosts | Assets | Requests | Wall time (5 warm runs) |
|---|---:|---:|---:|---|
| Plain fixture plan | 2 | 10 | 0 | 91–102 ms (median ~94 ms) |
| Fixture + Shodan + Censys + CT import + CT cache | 4 | 15 | 0 | 87–110 ms (median ~94 ms) |
| Second run with the same CT cache (cache hit) | 4 | 15 | 0 | ~110 ms (single run) |
| `mcpmap import` (Shodan + Censys, scoped) | n/a | 6 candidates (7 records, 2 out-of-scope skipped) | 0 | ~100 ms (single run) |

Notes:

- The first invocation of a freshly built binary in a shell is slower (~1 s)
  due to OS file-cache effects; the ranges above are warm runs.
- The imported run adds 5 assets to the fixture baseline: the imported origin
  URLs `http://plain.demo.test:8080/` (Shodan), `https://import-only.demo.test/`,
  `https://import-only.demo.test:8443/` and `https://mcp.demo.test/` (Censys),
  plus `https://agents.demo.test/` (Shodan); imported services do not generate
  the five well-known candidate paths. Imported origins that coincide with
  fixture hosts (`mcp.demo.test`, `agents.demo.test`, `import-only.demo.test`)
  merge their evidence into `sources`; for example the fixture candidate
  `https://mcp.demo.test/mcp` (deduped with Shodan's `/mcp` record) carries
  `sources: ["censys","ct","ct-import","fixture","shodan"]`.
- Two out-of-scope hosts in the synthetic exports (`out-of-scope.example` in
  the Shodan file and in the Censys file) are skipped and counted in warnings;
  two CT names without a resolved IP (`ct-mcp.demo.test`, `unresolved.demo.test`)
  are skipped with fixture warnings.
- With the default TTL the second run reads the CT names from `ct-cache.json`
  instead of re-importing them; no network call is involved in either run
  because `--offline` and `--passive-fixture` are set.

## 3. Test suite

```sh
go test -count=1 ./...
python -X utf8 scripts/action/test-action.py bin/mcpmap
```

Observed:

| Suite | Result |
|---|---|
| `go test -count=1 ./...` | 12 packages, 104 tests passed, 0 failed, 0 skipped (Windows, `amd64`) |
| `scripts/action/test-action.py bin/mcpmap` | 9 scenario groups passed (loopback mock GitHub API + mock webhook + real binary) |
| `go vet ./...` | clean |
| `node --check scripts/action/diff.mjs` | clean |
| `python -X utf8 -m py_compile scripts/*.py scripts/action/test-action.py` | clean |

The action test includes one scenario (`mode: active` with `active_probing:
false`) asserting that mcpmap stays passive and sends **0** requests, and one
scenario (webhook returning HTTP 500) asserting exactly 3 bounded delivery
attempts with a non-fatal warning.

## 4. Scanning this repository

MCPMap discovers network endpoints, not files, so scanning the repository
itself only makes sense as a **plan against the repository's own synthetic demo
scope** (the same run the `scheduled-diff.yml` workflow performs):

```sh
./bin/mcpmap plan --scope examples/plan-scope.yaml \
  --passive-fixture examples/passive-fixture.json --offline \
  --out json --output self-plan.json --fail-on none --now 2026-12-27T00:00:00Z
```

Observed: 2 hosts (`agents.demo.test`, `mcp.demo.test`), 10 candidate assets
(5 per host), **0 findings**, 0 requests. The only assets in scope are the
reserved `.test` demo names from `examples/`; nothing in the repository is
probed. Findings on real targets are not claimed here.

## 5. What is not measured here

- No live CT (`certspotter`, `crt.sh`), Shodan or Censys service was contacted;
  the live-CT code path is covered by unit tests using a local `httptest`
  server through a rewriting transport.
- No real engagement data, real domains or external hosts were scanned.
- GitHub Actions timing (CI matrix, artifact download, real Slack delivery) is
  not included; the workflow runs against the synthetic demo scope only.
