# MCPMap

**Passive-first external attack surface discovery for MCP, A2A and AI-agent endpoints.**

MCPMap finds shadow MCP servers, A2A agents and OAuth metadata exposed on domains you are **explicitly authorized** to assess, fingerprints them with safe read-only probes, keeps a baseline inventory, and reports exposure risks with an auditable request log.

[![CI](https://github.com/Amirhosseing/mcpmap/actions/workflows/ci.yml/badge.svg)](https://github.com/Amirhosseing/mcpmap/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Amirhosseing/mcpmap/badge)](https://scorecard.dev/viewer/?uri=github.com/Amirhosseing/mcpmap)
[![Release](https://img.shields.io/github/v/release/Amirhosseing/mcpmap)](https://github.com/Amirhosseing/mcpmap/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go 1.27.5+](https://img.shields.io/badge/Go-1.27.5%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Status: alpha](https://img.shields.io/badge/status-alpha-orange.svg)](#limits-and-roadmap)

```text
$ mcpmap doctor

MCPMap self-test (local dummy servers + synthetic baseline; no public network)
scope authorization gate: enforced
requests to local dummy servers: 5
assets probed/observed: 6
findings: 8
  ASM-001  high     findings=1  MCP server enumerates tools without authentication
  ASM-002  medium   findings=1  MCP server exposes high-impact tools
  ASM-003  medium   findings=1  Plaintext HTTP AI endpoint
  ASM-004  high     findings=1  A2A agent card exposes skills without declared authentication
  ASM-005  low      findings=1  TLS certificate issue on AI endpoint
  ASM-006  low      findings=1  OAuth dynamic client registration advertised
  ASM-007  medium   findings=1  New MCP or A2A asset since baseline
  ASM-008  high     findings=1  MCP tools or A2A skills/auth changed since baseline
rule coverage on self-test: 8/8
status: OK
```

## Safety model (read this first)

MCPMap is built for **authorized, scope-limited, passive-first** external attack surface management. It is not a general-purpose internet scanner.

1. **Written authorization is a hard gate.** `mcpmap` refuses to load a scope unless `authorization.accepted: true`, `authorized_by`, `contacts` and a non-expired `valid_until` are present.
2. **Passive-first.** `mcpmap plan` (and `scan` without `--active`) performs discovery and builds a candidate inventory **without sending any requests to targets**. Review the plan before probing.
3. **Double opt-in for active probes.** Requests are sent only when **both** the scope has `active_probing: true` **and** the CLI is invoked with `--active` (and not `--plan-only`).
4. **Read-only probes only.** Active mode implements only:
   - MCP JSON-RPC `initialize` and `tools/list` (two read-only handshakes; **no `tools/call` exists anywhere in the code**),
   - `GET` of `/.well-known/agent-card.json`, `/.well-known/agent.json`, `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`,
   - TLS certificate and HTTP header fingerprinting from those responses.
5. **Strict scope boundary.** Every request URL, and every redirect target, is checked against `allowed_domains` / `allowed_cidrs`. Out-of-scope redirects are blocked. Loopback/private IPs require `allow_private_addresses: true` **and** an allowed CIDR; link-local/metadata/multicast IPs are **always blocked**. CIDRs authorize literal IP endpoints; MCPMap does **not** sweep IP ranges.
6. **Rate-limited and budgeted.** Global RPS pacing, per-host and total request caps, response size limit and timeouts come from the scope `limits`. Refused requests are counted and audited.
7. **Every request is audited and hash-chained.** Active mode writes a JSONL audit log (method, URL, status, bytes, duration, sequence, notes, including `skipped_limit` entries). Every entry carries `prev_hash` and `hash` (SHA-256 chain, fixed genesis), and `mcpmap audit verify` detects edited, reordered or removed entries. See [docs/audit-log.md](docs/audit-log.md).
8. **No credentials, no cookies, no auth bypass.** Requests are unauthenticated probes, same as any external client. `TLS verification is disabled for observation only` so self-signed/expired certificates can be fingerprinted; no secrets are sent.
9. **No proxy.** The HTTP transport ignores `HTTP_PROXY`/`HTTPS_PROXY` so traffic cannot silently leave through an unexpected path.

If you need to test internal services, model them as explicit authorized endpoints and keep `allow_private_addresses` limited to the exact CIDRs. See [docs/SAFETY.md](docs/SAFETY.md).

## Install

Prebuilt binaries for Linux, macOS and Windows are published on the [releases page](https://github.com/Amirhosseing/mcpmap/releases); see [Verifying releases](#verifying-releases) before running downloaded archives.

```sh
# Homebrew (macOS / Linux) — this repository also doubles as a tap
brew tap Amirhosseing/mcpmap https://github.com/Amirhosseing/mcpmap && brew install mcpmap

# Scoop (Windows) — this repository also doubles as a bucket
scoop bucket add mcpmap https://github.com/Amirhosseing/mcpmap && scoop install mcpmap

# Go install
go install github.com/Amirhosseing/mcpmap/cmd/mcpmap@latest
```

A Windows Package Manager (winget) singleton manifest is maintained at [`packaging/winget/Amirhosseing.MCPMap.yaml`](packaging/winget/Amirhosseing.MCPMap.yaml); submission to `microsoft/winget-pkgs` is manual (for example `wingetcreate submit`). Packaging manifests are refreshed after each release by [`scripts/update_packaging.py`](scripts/update_packaging.py) (run `python3 scripts/update_packaging.py --version <ver> --checksums dist/checksums.txt --check` to verify them).

## Quick start

Requires Go 1.27.5+.

```sh
git clone https://github.com/Amirhosseing/mcpmap.git
cd mcpmap

go build -o bin/mcpmap ./cmd/mcpmap

# Offline self-test (local dummy servers; no public network)
./bin/mcpmap doctor
go test ./...

# Write an authorization scope template
./bin/mcpmap init-scope --output scope.yaml
# Fill in authorization + targets, keep active_probing: false for the first pass.

# Passive plan using an offline fixture (deterministic, no CT/DNS traffic)
./bin/mcpmap plan --scope examples/plan-scope.yaml --passive-fixture examples/passive-fixture.json \
  --out html --output plan.html

# Active scan (only after authorization and plan review)
./bin/mcpmap scan --scope scope.yaml --active --audit audit.jsonl \
  --save-inventory inventory.json --out html --output report.html --fail-on high

# Next scan compares against the saved inventory automatically
./bin/mcpmap scan --scope scope.yaml --active --audit audit-2.jsonl \
  --save-inventory inventory.json --out html --output report-2.html

# Compare two saved inventories offline
./bin/mcpmap diff inventory.json inventory-2.json

# Optional: sign inventory/audit files with Ed25519 and verify with a pinned public key
./bin/mcpmap keygen --private mcpmap-private.pem --public mcpmap-public.pem
./bin/mcpmap sign inventory.json --key mcpmap-private.pem
./bin/mcpmap verify inventory.json --public-key mcpmap-public.pem

# Verify the audit log hash chain (detects edits, reordering, removed entries)
./bin/mcpmap audit verify audit.jsonl
# Pin the head/count to also detect tail truncation
./bin/mcpmap audit verify audit.jsonl --expect-head <hash> --expect-count 12

# Strict signed workflow: verify baseline inputs, sign saved output
./bin/mcpmap diff --require-signature --public-key mcpmap-public.pem old.json new.json --out jsonl
./bin/mcpmap scan --scope scope.yaml --active --baseline inventory.json \
  --require-signature --public-key mcpmap-public.pem --signing-key mcpmap-private.pem \
  --save-inventory inventory.json --out html --output report.html
```

On Windows PowerShell, use `.\bin\mcpmap.exe`.

## Verifying releases

Every release archive (`*.tar.gz` / `*.zip`), every CycloneDX 1.5 SBOM
(`*.cdx.json`, one per archive) and `checksums.txt` carries a GitHub
build-provenance attestation and a keyless cosign signature bundle
(`*.sigstore.json`). `checksums.txt` lists all archives and SBOMs. Download
the assets for a release (for example `v0.5.1`; substitute the tag and
archive name) into one directory, then verify before running:

```sh
sha256sum -c checksums.txt --ignore-missing
gh attestation verify mcpmap_0.5.1_linux_amd64.tar.gz --repo Amirhosseing/mcpmap
cosign verify-blob --bundle mcpmap_0.5.1_linux_amd64.tar.gz.sigstore.json \
  --certificate-identity "https://github.com/Amirhosseing/mcpmap/.github/workflows/release.yml@refs/tags/v0.5.1" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  mcpmap_0.5.1_linux_amd64.tar.gz
```

Use the same `gh attestation verify` / `cosign verify-blob` commands for any
archive, its `*.cdx.json` SBOM, or `checksums.txt` (with the matching
`*.sigstore.json` bundle and tag identity). The release workflow runs these
verification commands in CI before publishing anything. CodeQL and OpenSSF
Scorecard also run in CI (`.github/workflows/codeql.yml`,
`.github/workflows/scorecard.yml`).

## Commands

| Command | Purpose |
|---|---|
| `mcpmap init-scope` | Write a scope.yaml template to fill in and get authorized |
| `mcpmap plan` | Passive discovery + candidate inventory only; never sends probes |
| `mcpmap scan` | Passive discovery, optional `--active` probes, inventory, diff, risk findings, report |
| `mcpmap diff <old> <new>` | Compare two saved inventory files (text/JSON/JSONL/Markdown); optional signature enforcement |
| `mcpmap audit verify <audit.jsonl>` | Verify the hash chain of an audit log (alias: `mcpmap verify-audit`) |
| `mcpmap keygen` | Generate an Ed25519 key pair for detached file signatures |
| `mcpmap sign <file>` | Sign an inventory JSON or audit JSONL file into a detached `<file>.sig` |
| `mcpmap verify <file> --public-key PUB` | Verify a detached signature and file digest before trusting/diffing it |
| `mcpmap detections` | List the 8 built-in ASM rules (`--json` available) |
| `mcpmap doctor` | Offline end-to-end self-test with local dummy MCP/A2A/OAuth/TLS servers; checks 8/8 rule coverage |
| `mcpmap version` | Print version information |

### `scan` flags

| Flag | Default | Meaning |
|---|---|---|
| `--scope FILE` | required | Authorization scope YAML/JSON |
| `--active` | false | Send safe active probes; also requires `active_probing: true` in scope |
| `--plan-only` | false | Discover candidates only; overrides `--active` |
| `--passive-fixture FILE` | none | Offline passive discovery JSON (skips CT/DNS network calls) |
| `--audit FILE` | `<output>.audit.jsonl` or `mcpmap-audit.jsonl` | JSONL audit log for active requests/skips |
| `--out text\|json\|markdown\|html` | text | Report format |
| `--output/-o FILE` | stdout | Report path |
| `--fail-on critical\|high\|medium\|low\|none` | high | Exit 2 when findings meet threshold |
| `--baseline FILE` | none | Previous inventory for diff findings |
| `--baseline-sig FILE` | `<baseline>.sig` | Detached signature path used when verifying the baseline |
| `--save-inventory FILE` | none | Write current inventory. If it exists and `--baseline` is not set, it is used as baseline. |
| `--public-key FILE` | none | Verify the baseline inventory's detached Ed25519 `.sig` before loading/probing (and the saved output if signed) |
| `--require-signature` / `--verify-signatures` | false | Strict mode: require `--public-key`; require a valid signature for any baseline input; when `--save-inventory` is set, also require `--signing-key` to sign the output |
| `--signing-key FILE` | none | Sign `--save-inventory` output with this Ed25519 private key (writes `<file>.sig`) |
| `--now RFC3339` | now | Fix `generated_at`/`observed_at` for tests/reproducibility |

Signature enforcement fails closed **before any target traffic**: missing or
invalid keys, key-pair mismatch, unsigned baselines, wrong keys and tampered
baseline files all exit `1` with no requests sent. With `--signing-key`, the
saved inventory is signed after writing and verified against `--public-key`
when both are supplied.

### `diff` flags

| Flag | Default | Meaning |
|---|---|---|
| `--out text\|json\|jsonl\|markdown` | text | Diff output format; `jsonl` emits deterministic `mcpmap.diff_event/v1` lines (summary, added, removed, changed sorted by URL) |
| `--output/-o FILE` | stdout | Write diff to file |
| `--public-key FILE` | none | Verify detached `.sig` files for both inventories before diffing |
| `--require-signature` / `--verify-signatures` | false | Strict mode: require `--public-key` and valid signatures for both inputs |
| `--baseline-sig FILE` / `--current-sig FILE` | `<input>.sig` | Custom detached signature paths for the two inputs |

Exit codes: `0` success, `1` usage/runtime/scope/signature error, `2` findings met `--fail-on`.

Modes shown in reports: `plan` (candidate-only, no requests), `passive` (no probes performed), `active` (safe probes performed).

## Authorization scope

Generate a template with `mcpmap init-scope --output scope.yaml`, or start from [examples/plan-scope.yaml](examples/plan-scope.yaml). See [docs/scope.md](docs/scope.md) for every field.

```yaml
schema: mcpmap.scope/v1
engagement: ACME-2026-12
authorization:
  accepted: true
  authorized_by: "Jane Doe, CISO"
  valid_until: "2027-03-31"
  contacts: ["security@example.com"]
allowed_domains: ["example.com"]
allowed_cidrs: ["203.0.113.0/24"]
allow_private_addresses: false
endpoints:
  - url: "https://mcp.example.com/mcp"
    kind: "mcp"
seeds: ["example.com"]
active_probing: false
limits:
  requests_per_second: 2
  max_requests_per_host: 6
  max_total_requests: 100
  timeout_seconds: 5
  max_response_bytes: 65536
passive:
  ct: true
  dns: true
  ct_source: certspotter
```

- `allowed_domains` matches the domain and any subdomain (`example.com`, `mcp.example.com`). Wildcards and IPs are rejected there.
- `allowed_cidrs` authorizes literal IP endpoints. CIDR ranges are **not** enumerated; there is no port sweep or host discovery.
- `endpoints` are explicit authorized URLs. `kind` may be `mcp`, `a2a`, `oauth_metadata` or omitted (inferred from path).
- `active_probing: false` keeps every scan passive even if `--active` is passed.
- `authorization.valid_until` accepts `YYYY-MM-DD` (valid through end of that UTC day) or RFC3339.

## How discovery and probing work

```text
Scope (authorization gate) + passive fixture / CT logs / DNS / explicit endpoints
        │
        ▼
Passive discovery                                               no target traffic
  ├─ seeds + CT (CertSpotter or crt.sh) or offline fixture
  ├─ DNS resolution (real resolver or fixture)
  └─ candidate URL generation: /mcp, OAuth metadata, agent cards
        │
        ▼  (requires active_probing: true AND --active AND not --plan-only)
Safe read-only prober                                          rate-limited + audited
  ├─ MCP: JSON-RPC initialize → tools/list (never tools/call)
  ├─ A2A: GET agent-card.json (name, skills, securitySchemes, security)
  ├─ OAuth: GET protected-resource / authorization-server metadata
  ├─ TLS: version, cipher, cert subject/issuer/SAN/expiry/self-signed/hostname
  └─ HTTP: status, selected headers, Server
        │
        ▼
Inventory (mcpmap.inventory/v1) ──► optional baseline diff
        │
        ▼
8 ASM risk rules ──► text / JSON / Markdown / HTML report + audit log reference
```

### Passive discovery

- **With `--passive-fixture`:** no CT or DNS network calls. Fixture JSON:
  ```json
  {
    "certificates": [{"domain": "mcp.demo.test", "issuer": "CN=Demo CA"}],
    "resolved": {"mcp.demo.test": ["203.0.113.10"], "agent.demo.test": ["203.0.113.11"]},
    "hostnames": ["extra.demo.test"]
  }
  ```
  Certificates and resolved keys are filtered through the scope; wildcard names are ignored; hosts without resolved IPs are skipped with a warning. Explicit `endpoints` are always included as candidates.
- **Without a fixture:** for each seed (or allowed domain), MCPMap queries the configured CT source (`certspotter` or `crt.sh`), filters names into allowed domains, resolves them with DNS if `passive.dns: true`, and skips unresolved names. CT providers can rate-limit or be unavailable; the scan continues with seeds/explicit endpoints.
- **Candidate paths per discovered host:** `/mcp`, `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`, `/.well-known/agent-card.json`, `/.well-known/agent.json` — five candidates per host. With default `max_requests_per_host: 6`, a discovered host can complete the two MCP handshakes plus metadata GETs inside budget; lower caps cause later requests to be skipped and audited.

### MCP probing

1. `POST` JSON-RPC `initialize` (`protocolVersion: 2025-06-18`, client name `mcpmap`).
2. If the response is an auth challenge (HTTP 401/403 or `WWW-Authenticate`), record `auth_required` and schemes; stop.
3. If a JSON-RPC result is returned, record `serverInfo`, `protocolVersion`, `capabilities`, then send `POST tools/list`.
4. If `tools/list` returns a result without credentials, `unauthenticated: true` and tool metadata (name, description, `readOnlyHint`, `destructiveHint`) are stored. **`tools/call` is never sent.**
5. If `tools/list` returns an auth challenge/error, mark `auth_required` and keep the initialize metadata. If the budget is exhausted between the two calls, tools stay empty and no unauthenticated claim is made.

Note: "unauthenticated" means **tools are enumerable without credentials**; individual tool calls may still enforce authorization. Treat `ASM-001` as an information-exposure finding and verify call-time authorization manually.

### A2A and OAuth probing

- Agent card parser reads `name`, `description`, `url`, `version`, `skills[].name`, `securitySchemes` keys, `security` requirement keys and `capabilities` keys.
- OAuth parsers read `issuer`, `authorization_servers`, `scopes_supported`, `registration_endpoint`, `bearer_methods_supported`; any document containing recognized fields is classified as `oauth_metadata`.

## Findings

| ID | Default severity | Title | Trigger |
|---|---|---|---|
| ASM-001 | high (critical with high-impact tools) | MCP server enumerates tools without authentication | MCP `tools/list` succeeded without credentials and returned ≥1 tool |
| ASM-002 | medium | MCP server exposes high-impact tools | Tool name/`destructiveHint` matches high-impact patterns (exec/shell/delete/write/fetch/sql/query/refund/…) |
| ASM-003 | medium | Plaintext HTTP AI endpoint | Reachable MCP/A2A/OAuth asset over `http://` on a non-loopback host |
| ASM-004 | high | A2A agent card exposes skills without declared authentication | Agent card lists skills with no `securitySchemes` and no `security` |
| ASM-005 | low/medium/high | TLS certificate issue | Self-signed/name mismatch (≥low), expiring ≤30 days (≥medium), expired (high) |
| ASM-006 | low | OAuth dynamic client registration advertised | OAuth metadata includes `registration_endpoint` |
| ASM-007 | medium | New MCP or A2A asset since baseline | Baseline diff added a reachable MCP/A2A asset |
| ASM-008 | high | MCP tools or A2A skills/auth changed since baseline | Diff shows tools/skills added/removed, `auth_required`/`unauthenticated` changed |

Full definitions, false positives and limits are in [docs/findings.md](docs/findings.md). Reports include authorization context, request/skip counts, audit log path, assets, findings, hosts and baseline diff.

## Inventory and baseline diff

- Inventory schema `mcpmap.inventory/v1` stores assets keyed by deterministic `asset:<sha256(url)[:12]>`, along with kind, state, HTTP/TLS observations, MCP/A2A/OAuth metadata and `observed_at`. The published JSON Schema (draft 2020-12) is [schemas/mcpmap.inventory.v1.schema.json](schemas/mcpmap.inventory.v1.schema.json); see [schemas/README.md](schemas/README.md) for the compatibility policy. `go test ./...` validates a fresh inventory produced from the offline passive fixture against it, and a deterministic example lives at [schemas/examples/passive-plan-inventory.json](schemas/examples/passive-plan-inventory.json).
- The first active scan can write `--save-inventory inventory.json`; a later scan with the same `--save-inventory` automatically loads the existing file as baseline (or pass `--baseline` explicitly) and writes the updated inventory.
- Diff detects added/removed URLs and per-URL changes: kind/state/status, MCP tools added/removed, auth state, MCP/A2A versions, A2A skills, security scheme counts, OAuth registration endpoint and TLS certificate hash.
- `mcpmap diff old.json new.json --out text|json|jsonl|markdown` works offline. `--out json` emits the `inventory.Diff` object; `--out jsonl` emits deterministic `mcpmap.diff_event/v1` lines (a `summary` line, then `added`, `removed`, `changed` events sorted by URL) for SIEM/CI pipelines.
- **Opt-in signature enforcement:** `mcpmap diff --require-signature --public-key pub.pem old.json new.json` verifies both detached `.sig` files before loading (use `--public-key` alone to imply the same check). On `scan`, `--require-signature` (or `--public-key`) verifies the baseline before any probes are sent; with `--save-inventory` it requires `--signing-key` to sign the new inventory and verifies the result. Unsigned, tampered or wrong-key files fail closed with exit `1`.
- **Audit log integrity:** audit entries are hash-chained (`prev_hash`/`hash`); verify with `mcpmap audit verify audit.jsonl` (or `mcpmap verify-audit`). The chain detects edits, reordering and removed leading/middle entries; pin `--expect-head`/`--expect-count` (or sign the log with `mcpmap sign`) to detect tail truncation. Reusing an existing audit path verifies and continues the chain; tampered or pre-v0.5 unchained logs are refused. Schema and algorithm: [docs/audit-log.md](docs/audit-log.md).

## Evidence and privacy notes

- Reports contain target URLs, headers, certificate details, MCP server/tool names and A2A skill names. Tool descriptions are clipped to 220 chars; response bodies are capped by `max_response_bytes` and not stored in inventory. Treat reports, inventories and audit logs as confidential.
- No credentials or cookies are sent. No response bodies are persisted (only parsed metadata).
- HTML reports auto-escape all untrusted fields via `html/template`.
- Findings are exposure leads, not proof of exploitability. Confirm ownership and call-time authorization through authorized manual testing.

## Limits and roadmap

**Known limits (alpha):**

- No IP-range sweeping, port scanning, DNS brute-force, subdomain wordlists or virtual-host fuzzing.
- MCP transports: Streamable HTTP JSON-RPC on explicit endpoints, plus **legacy HTTP+SSE** (GET event stream → `endpoint` event → POST `initialize` / `notifications/initialized` / `tools/list`, bounded pages and tools). Scope `transport: auto` (default) tries Streamable first and falls back to SSE only on a 404/405/406 for the POST (in-scope, same host, budgeted and audited); `transport: streamable` disables fallback; `transport: sse` uses legacy SSE directly. Announced message endpoints must stay in scope and on the same origin. No `tools/call`, no stdout JSON-RPC on GET, no re-subscription.
- `tools/list` follows `nextCursor` for at most 5 pages, up to 200 tools total; repeated cursors stop pagination. Each page is a normal budgeted, rate-limited, audited request, so low request budgets may truncate pagination.
- CT sources depend on third-party APIs (`certspotter`, `crt.sh`) and can be rate-limited; the `--passive-fixture` mode is deterministic and offline.
- A2A probing covers the two common well-known agent-card paths, not arbitrary registries.
- OAuth protected-resource metadata is probed at the host root, not per-resource path suffix.
- No authentication, no credential handling, no exploitation, no `tools/call`.
- Signed inventories/audit logs use detached Ed25519 files (`<file>.sig`) via `keygen`/`sign`/`verify`; files are unsigned by default and signature enforcement in `scan`/`diff` is opt-in via `--require-signature`/`--public-key`. Detached signatures cover exact file bytes; audit hash chains detect edits/reordering/leading-or-middle deletion, while tail truncation of an unsigned, unpinned audit log is not detectable (use `--expect-head`, `--expect-count`, or sign the log).
- Findings are heuristics with false positives/negatives; "unauthenticated tools/list" does not mean tools are callable.

**Roadmap:**

- v0.5 delivered: hash-chained audit logs with `audit verify`, opt-in strict signature enforcement in `diff`/`scan`, deterministic JSONL diff export.
- v0.5.1 delivered: dial-time resolved-address vetting for scope policy, signed release artifacts (CycloneDX 1.5 SBOMs, build-provenance attestations, keyless cosign bundles), published inventory JSON Schema, CodeQL + OpenSSF Scorecard workflows.
- Next: CT cache and additional A2A registry seeds, richer TLS chain analysis, scheduled baseline diffs, opt-in Slack/webhook alerts, optional Shodan/Censys passive import, OAuth flow metadata correlation, enterprise multi-engagement workspace.

See [CHANGELOG.md](CHANGELOG.md).

## Project layout

```text
mcpmap/
├── cmd/mcpmap/             # CLI
├── internal/
│   ├── scope/              # authorization scope, URL/domain/CIDR guards, expiry
│   ├── discover/           # CT/DNS/fixture discovery, candidate generation
│   ├── probe/              # limiter, audit JSONL, safe HTTP/MCP/A2A/OAuth/TLS probes
│   ├── inventory/          # inventory format, deterministic save/load, baseline diff
│   ├── risk/               # ASM-001 … ASM-008 findings
│   ├── report/             # text, JSON, Markdown, HTML renderers
│   ├── schemacheck/        # stdlib JSON Schema validator + schema tests
│   ├── selftest/           # offline doctor using local dummy servers
│   └── version/
├── Formula/mcpmap.rb       # Homebrew formula (repository doubles as a tap)
├── bucket/mcpmap.json      # Scoop manifest (repository doubles as a bucket)
├── packaging/winget/       # winget singleton manifest (manual submission)
├── schemas/                # published JSON Schema (mcpmap.inventory.v1) + example
├── scripts/                # build-release.sh, make-sbom.py, update_packaging.py
├── examples/               # offline plan scope + passive fixture
├── docs/                   # scope, safety, findings, audit-log schema
└── .github/workflows/      # ci, release (attest + cosign), codeql, scorecard
```

## Agent Security Stack

MCPMap is the **external ASM** layer of a seven-project open-source stack for securing AI agents and MCP:

| Layer | Project | Purpose |
|---|---|---|
| Prevent | [preflight](https://github.com/Amirhosseing/preflight) | Runtime-aware configuration preflight for self-hosted security stacks |
| Prevent | [agent-preflight](https://github.com/Amirhosseing/agent-preflight) | Offline, zero-execution preflight for AI coding agents and MCP configuration |
| Prevent (CI→cloud) | [trustgate](https://github.com/Amirhosseing/trustgate) | Offline CI-to-cloud OIDC identity trust auditor for GitHub Actions + AWS IAM |
| Detect | [preflight-detect](https://github.com/Amirhosseing/preflight-detect) | Testable detections, fixture replay and SIEM conversion for agent/MCP telemetry |
| Map identity | [agent-identity-graph](https://github.com/Amirhosseing/agent-identity-graph) | Blast-radius paths from agents to credentials, roles and resources |
| Respond | [agentir](https://github.com/Amirhosseing/agentir) | Offline DFIR, evidence vault and timeline reconstruction for coding agents |
| **External ASM** | **[mcpmap](https://github.com/Amirhosseing/mcpmap)** | **Authorized, passive-first discovery of external MCP, A2A and OAuth endpoints** |

Portfolio hub: [@Amirhosseing](https://github.com/Amirhosseing)

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md). Safety rules are non-negotiable: no exploitation, no auth bypass, no tools/call, no scope bypass, no unbounded requests, tests must use local servers or fixtures only. Never include real engagement scopes, target data, credentials or customer names.

## Security

Report vulnerabilities privately per [SECURITY.md](SECURITY.md). Do not include real target lists or scope files in issues.

## License

[Apache License 2.0](LICENSE).
