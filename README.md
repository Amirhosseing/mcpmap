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
assets probed/observed: 8
findings: 11
  ASM-001  high     findings=1  MCP server enumerates tools without authentication
  ASM-002  medium   findings=1  MCP server exposes high-impact tools
  ASM-003  medium   findings=1  Plaintext HTTP AI endpoint
  ASM-004  high     findings=1  A2A agent card exposes skills without declared authentication
  ASM-005  low      findings=2  TLS certificate issue on AI endpoint
  ASM-006  low      findings=1  OAuth dynamic client registration advertised
  ASM-007  medium   findings=1  New MCP or A2A asset since baseline
  ASM-008  high     findings=1  MCP tools or A2A skills/auth changed since baseline
  ASM-009  medium   findings=1  Weak TLS key or signature algorithm in certificate chain
  ASM-010  medium   findings=1  Certificate expiring soon or hostname mismatch
rule coverage on self-test: 10/10
status: OK
```

## Documentation

- This README: quick start, safety model, commands and flags, findings table, limits.
- [docs/scope.md](docs/scope.md): every scope field, passive fixture, CT cache, CT/Shodan/Censys imports.
- [docs/tls-analysis.md](docs/tls-analysis.md): certificate chain fields, `chain_valid`, issue tokens, ASM-009/ASM-010.
- [docs/findings.md](docs/findings.md): all 10 ASM rules with triggers, false positives and limits.
- [docs/SAFETY.md](docs/SAFETY.md): non-negotiable safety properties, imports, scheduled diffs/webhooks, prohibited uses.
- [docs/audit-log.md](docs/audit-log.md): hash-chained audit log schema, `audit verify`, workspace/CI notes.
- [docs/workspace.md](docs/workspace.md): multi-engagement workspace layout and commands.
- [docs/comparison.md](docs/comparison.md) and [docs/benchmark.md](docs/benchmark.md): scope comparison and reproducible synthetic evidence.
- [schemas/README.md](schemas/README.md) and [schemas/mcpmap.inventory.v1.schema.json](schemas/mcpmap.inventory.v1.schema.json): inventory JSON Schema (additive v0.6 fields included).
- [action.yml](action.yml) and [.github/workflows/scheduled-diff.yml](.github/workflows/scheduled-diff.yml): scheduled baseline diff action and example workflow.
- [CHANGELOG.md](CHANGELOG.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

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

# Passive plan merging offline Shodan/Censys/CT exports and a bounded TTL CT cache (no API calls)
./bin/mcpmap plan --scope examples/plan-scope.yaml --passive-fixture examples/passive-fixture.json \
  --shodan examples/shodan-export.json --censys examples/censys-export.json \
  --ct-json examples/ct-import.json --ct-cache .cache/ct.json --offline --out json --output plan.json

# Review an export on its own (scope optional; with --scope, out-of-scope hosts are skipped)
./bin/mcpmap import --shodan examples/shodan-export.json --censys examples/censys-export.json \
  --scope examples/plan-scope.yaml --out json

# Active scan (only after authorization and plan review)
./bin/mcpmap scan --scope scope.yaml --active --audit audit.jsonl \
  --save-inventory inventory.json --out html --output report.html --fail-on high

# Next scan compares against the saved inventory automatically
./bin/mcpmap scan --scope scope.yaml --active --audit audit-2.jsonl \
  --save-inventory inventory.json --out html --output report-2.html

# Compare two saved inventories offline
./bin/mcpmap diff inventory.json inventory-2.json

# Multi-engagement workspace (each engagement keeps its own scope/inventory/audit)
./bin/mcpmap workspace init ws
./bin/mcpmap workspace add ws --name ACME-2026 --scope scope.yaml --inventory inventory.json --audit audit.jsonl
./bin/mcpmap workspace list ws
./bin/mcpmap workspace diff ws --from ACME-2026 --to BETA-2027 --out jsonl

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
the assets for a release (for example `v0.6.0`; substitute the tag and
archive name) into one directory, then verify before running:

```sh
sha256sum -c checksums.txt --ignore-missing
gh attestation verify mcpmap_0.6.0_linux_amd64.tar.gz --repo Amirhosseing/mcpmap
cosign verify-blob --bundle mcpmap_0.6.0_linux_amd64.tar.gz.sigstore.json \
  --certificate-identity "https://github.com/Amirhosseing/mcpmap/.github/workflows/release.yml@refs/tags/v0.6.0" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  mcpmap_0.6.0_linux_amd64.tar.gz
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
| `mcpmap import` | Convert offline Shodan/Censys/CT JSON exports into passive candidates (no network, scope-filtered) |
| `mcpmap diff <old> <new>` | Compare two saved inventory files (text/JSON/JSONL/Markdown); optional signature enforcement |
| `mcpmap workspace <init\|add\|list\|diff>` | Manage a multi-engagement workspace (see [docs/workspace.md](docs/workspace.md)) |
| `mcpmap audit verify <audit.jsonl>` | Verify the hash chain of an audit log (alias: `mcpmap verify-audit`) |
| `mcpmap keygen` | Generate an Ed25519 key pair for detached file signatures |
| `mcpmap sign <file>` | Sign an inventory JSON or audit JSONL file into a detached `<file>.sig` |
| `mcpmap verify <file> --public-key PUB` | Verify a detached signature and file digest before trusting/diffing it |
| `mcpmap detections` | List the 10 built-in ASM rules (`--json` available) |
| `mcpmap doctor` | Offline end-to-end self-test with local dummy MCP/A2A/OAuth/TLS servers; checks 10/10 rule coverage |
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
| `--shodan FILE` | none | Offline Shodan export merged into candidates (`source: shodan`, scope-filtered, never resolved/probed passively) |
| `--censys FILE` | none | Offline Censys export merged into candidates (`source: censys`, scope-filtered) |
| `--ct-json FILE` | none | Offline CT import (`{"entries":[{"name":...}]}`) merged into candidate discovery and cached with `--ct-cache` |
| `--ct-cache FILE` | none | Bounded TTL JSON cache for passive CT lookups (read at start, written after discovery) |
| `--ct-cache-ttl DUR` | `24h` | Lifetime of new `--ct-cache` entries (Go duration, must be > 0) |
| `--ct-cache-max N` | `512` | Maximum entries kept in `--ct-cache` (1…10000) |
| `--offline` | false | Disable live CT and DNS calls (seeds, explicit endpoints, imports and cache only) |

Signature enforcement fails closed **before any target traffic**: missing or
invalid keys, key-pair mismatch, unsigned baselines, wrong keys and tampered
baseline files all exit `1` with no requests sent. With `--signing-key`, the
saved inventory is signed after writing and verified against `--public-key`
when both are supplied.

### `import` flags

| Flag | Default | Meaning |
|---|---|---|
| `--shodan FILE` / `--censys FILE` / `--ct-json FILE` | none | At least one offline export is required |
| `--scope FILE` | none | Optional authorized scope; when set, imported hosts outside `allowed_domains`/`allowed_cidrs` are skipped and counted (`skipped_out_of_scope`) |
| `--ct-cache FILE` (+ `--ct-cache-ttl`, `--ct-cache-max`) | none | With `--ct-json` and `--scope`, stores imported CT names in the cache (requires a valid scope) |
| `--out text\|json` | text | Output format (`mcpmap.import/v1` for JSON) |
| `--output/-o FILE` | stdout | Write output to file |
| `--now RFC3339` | now | Fix `generated_at` |

Imports are passive and offline: no network request is made, no DNS lookup is
performed for imported hosts, and imported records become `candidate` assets
only. See [docs/scope.md](docs/scope.md) for the accepted export shapes and
bounds.

### `workspace` commands

```sh
mcpmap workspace init DIR
mcpmap workspace add DIR --name ENG --scope FILE [--inventory FILE] [--audit FILE] [--signing-key-ref REF] [--notes TEXT]
mcpmap workspace list DIR [--json]
mcpmap workspace diff DIR --from A --to B [--out text|json|jsonl|markdown] [--public-key PUB] [--require-signature]
```

Each engagement keeps its own copied scope, optional inventory (+ `.sig`), audit
log and signing-key reference; nothing is merged across engagements and no
network traffic is generated. See [docs/workspace.md](docs/workspace.md).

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
Scope (authorization gate) + passive fixture / CT logs (with --ct-cache) / DNS / explicit endpoints
        + offline imports (--shodan, --censys, --ct-json)                    no target traffic
        │
        ▼
Passive discovery
  ├─ seeds + CT (CertSpotter or crt.sh; cache hit skips the request) or offline fixture
  ├─ CT import names (--ct-json) + Shodan/Censys services → scope-filtered candidates
  ├─ DNS resolution (real resolver or fixture; disabled with --offline)
  └─ candidate URL generation: /mcp, OAuth metadata, agent cards
        │
        ▼  (requires active_probing: true AND --active AND not --plan-only)
Safe read-only prober                                          rate-limited + audited
  ├─ MCP: JSON-RPC initialize → tools/list (never tools/call)
  ├─ A2A: GET agent-card.json (name, skills, securitySchemes, security)
  ├─ OAuth: GET protected-resource / authorization-server metadata
  ├─ TLS: version, cipher + full presented chain (subject/issuer/SANs/validity/
  │       key/signature/SHA-256/is-CA/self-signed/order) → chain_valid, issues[]
  └─ HTTP: status, selected headers, Server
        │
        ▼
Inventory (mcpmap.inventory/v1, sources[] additive) ──► optional baseline diff
        │
        ▼
10 ASM risk rules ──► text / JSON / Markdown / HTML report + audit log reference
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
- **CT cache (`--ct-cache FILE`):** bounded (default 512 entries, max 10,000) and TTL-limited (default 24h) JSON cache of CT results per `(source, seed)`. A hit within TTL avoids the third-party CT request; a corrupt or oversized cache is ignored with a warning. Imported CT names (`--ct-json`) are cached under every seed they belong to and reused by later runs. Details in [docs/scope.md](docs/scope.md).
- **Offline imports (`--shodan`, `--censys`, `--ct-json`):** read local export files only (no Shodan/Censys/CT API calls), filter every hostname/IP through the scope, and add in-scope records as `candidate` assets with `source` `shodan`/`censys`/`ct-import`. Imported services are never resolved via DNS and are only contacted in active mode under the normal double opt-in. Deduped assets list all evidence in the additive `sources[]` field; the inventory top level also records `sources[]` (for example `passive:fixture`, `import:shodan`). `mcpmap import` exposes the same conversion on its own.
- **`--offline`:** disables live CT and DNS calls for `scan`/`plan` without a fixture; only seeds, explicit endpoints, imports and cached CT names are used.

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

### TLS chain analysis

Active probes record every certificate the endpoint presents (up to 12), in wire order, and parse each into `tls.chain[]`: subject, issuer, SANs (DNS + IP), validity, key type/size, signature algorithm, SHA-256 fingerprint, `is_ca`, `self_signed`, `expired`/`not_yet_valid`, `key_weak`/`signature_weak`, and link/order evidence (`signed_by_next`, `issuer_of_next`, `order_issue`). The leaf summary also gains `leaf_key_type`, `leaf_key_bits` and `leaf_signature_algorithm`, and the observation carries `chain_valid`, `chain_order_ok`, `chain_verified_by` and canonical `issues[]` tokens (`expired`, `not_yet_valid`, `expiring_soon`, `hostname_mismatch`, `self_signed`, `weak_key`, `weak_signature`, `missing_intermediate`, `chain_order`, `chain_invalid`, `chain_expired`, `chain_not_yet_valid`).

TLS verification stays disabled for observation: `chain_valid` means the presented chain verifies against the scanning host's system roots **or** forms a complete self-signed chain — it is not a statement that the certificate is trusted for the scanned host. No raw DER is stored. Full field reference, semantics and limits: [docs/tls-analysis.md](docs/tls-analysis.md).

## Scheduled baseline diff action

[`action.yml`](action.yml) is a composite GitHub Action (Node 20 runner [`scripts/action/diff.mjs`](scripts/action/diff.mjs), zero npm dependencies) that runs `mcpmap scan` inside an authorized scope file, diffs the new inventory against a baseline inventory (explicit `baseline-file` or the newest non-expired `mcpmap-baseline` artifact from the default branch via `mcpmap diff --out json`), fails when `added > max-added` or `changed > max-changed`, and optionally POSTs a Slack-compatible JSON summary to `webhook-url` (bounded retries, non-fatal warnings, never sent with `dry-run: true`). It writes a job summary and step outputs (`added`, `removed`, `changed`, `assets`, `baseline-used`, `would-fail`, `exit-code`, `webhook-status`).

Safety: `mode` defaults to `plan` (zero target requests). `mode: passive` runs discovery without probes. `mode: active` passes `--active`, and mcpmap only probes when the scope file also sets `active_probing: true`; an invalid or unauthorized scope fails the step (exit `1`) before any discovery. `dry-run: true` reports the verdict but exits `0` and posts nothing. When `binary` is not set the action downloads the pinned release archive and verifies its SHA-256 against `checksums.txt`.

[`.github/workflows/scheduled-diff.yml`](.github/workflows/scheduled-diff.yml) is a weekly (`cron`) + `workflow_dispatch` example that runs the action against this repository's synthetic offline demo scope (`examples/plan-scope.yaml` + `examples/passive-fixture.json`) and uploads the baseline artifact; CI's `action-test` job runs `python3 scripts/action/test-action.py bin/mcpmap`, which exercises the runner against a local mock GitHub API, mock webhook and real binary (loopback only).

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
| ASM-009 | medium | Weak TLS key or signature algorithm in certificate chain | Leaf key < RSA 2048 / ECDSA 256, DSA or unknown key; SHA-1/MD5 signature on the leaf or a presented chain certificate |
| ASM-010 | medium (high for chain problems) | Certificate expiring soon or hostname mismatch | Leaf expiring ≤ 30 days, not yet valid, hostname mismatch, chain certificate expiring/expired/not yet valid, or `missing_intermediate` / `chain_order` / `chain_invalid` / `chain_valid: false` |

Full definitions, false positives and limits are in [docs/findings.md](docs/findings.md). Reports include authorization context, request/skip counts, audit log path, assets, findings, hosts and baseline diff.

## Inventory and baseline diff

- Inventory schema `mcpmap.inventory/v1` stores assets keyed by deterministic `asset:<sha256(url)[:12]>`, along with kind, state, HTTP/TLS observations, MCP/A2A/OAuth metadata and `observed_at`. v0.6.0 adds only optional fields: inventory-level `sources[]`, asset-level `sources[]`, and the TLS chain fields (`leaf_key_type`, `leaf_key_bits`, `leaf_signature_algorithm`, `chain[]`, `chain_valid`, `chain_order_ok`, `chain_verified_by`, `issues[]`). The published JSON Schema (draft 2020-12) is [schemas/mcpmap.inventory.v1.schema.json](schemas/mcpmap.inventory.v1.schema.json); see [schemas/README.md](schemas/README.md) for the compatibility policy. `go test ./...` validates a fresh inventory produced from the offline passive fixture, an imported inventory and a real active-scan inventory with a TLS chain against it, and a deterministic example lives at [schemas/examples/passive-plan-inventory.json](schemas/examples/passive-plan-inventory.json).
- The first active scan can write `--save-inventory inventory.json`; a later scan with the same `--save-inventory` automatically loads the existing file as baseline (or pass `--baseline` explicitly) and writes the updated inventory.
- Diff detects added/removed URLs and per-URL changes: kind/state/status, MCP tools added/removed, auth state, MCP/A2A versions, A2A skills, security scheme counts, OAuth registration endpoint and TLS leaf certificate hash. Diff semantics are unchanged in v0.6.0; the new TLS chain/key/lifecycle observations are evaluated by ASM-005/ASM-009/ASM-010 on the current inventory.
- `mcpmap workspace diff DIR --from A --to B` compares two engagements' inventories with the same engine and output formats (plus optional signature enforcement).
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
- CT sources depend on third-party APIs (`certspotter`, `crt.sh`) and can be rate-limited; the `--passive-fixture`, `--ct-json`, `--ct-cache`, `--shodan`/`--censys` and `--offline` paths are deterministic and offline.
- **TLS chain analysis limits:** at most 12 presented certificates are parsed; chain evaluation uses the scanning host's trust store, so private CAs, omitted roots and minimal container CA bundles produce `missing_intermediate`; revocation (OCSP/CRL), CT inclusion, CAA and pinning are not checked; key-strength thresholds (RSA 2048, ECDSA 256) are fixed. See [docs/tls-analysis.md](docs/tls-analysis.md).
- **Passive imports:** Shodan/Censys/CT JSON are **offline export files only** — MCPMap has no Shodan or Censys API client and does not query those services. Imported records are third-party evidence, are not verified by probing unless active mode is separately authorized, and are never enriched with DNS lookups. Export files are bounded (16 MiB, 20,000 records) and unknown/malformed documents fail closed.
- **Scheduled diff action:** the bundled action and example workflow are tested against a local mock API and webhook; the GitHub API artifact download path and real Slack delivery are exercised only in GitHub Actions (the workflow runs against the synthetic demo scope, so it proves the pipeline, not a real engagement). Webhook payloads contain asset URLs — configure `webhook-url` only for an approved destination.
- **Workspaces:** a workspace is a local index of separate engagement directories; it does not merge scopes or inventories, does not sign or encrypt anything, and `--signing-key-ref` is a label only. There is no locking for concurrent `workspace add` calls.
- A2A probing covers the two common well-known agent-card paths, not arbitrary registries.
- OAuth protected-resource metadata is probed at the host root, not per-resource path suffix.
- No authentication, no credential handling, no exploitation, no `tools/call`.
- Signed inventories/audit logs use detached Ed25519 files (`<file>.sig`) via `keygen`/`sign`/`verify`; files are unsigned by default and signature enforcement in `scan`/`diff` is opt-in via `--require-signature`/`--public-key`. Detached signatures cover exact file bytes; audit hash chains detect edits/reordering/leading-or-middle deletion, while tail truncation of an unsigned, unpinned audit log is not detectable (use `--expect-head`, `--expect-count`, or sign the log).
- Findings are heuristics with false positives/negatives; "unauthenticated tools/list" does not mean tools are callable.

**Roadmap:**

- v0.5 delivered: hash-chained audit logs with `audit verify`, opt-in strict signature enforcement in `diff`/`scan`, deterministic JSONL diff export.
- v0.5.1 delivered: dial-time resolved-address vetting for scope policy, signed release artifacts (CycloneDX 1.5 SBOMs, build-provenance attestations, keyless cosign bundles), published inventory JSON Schema, CodeQL + OpenSSF Scorecard workflows.
- v0.6.0 delivered: richer TLS chain analysis with ASM-009/ASM-010, bounded TTL CT cache (`--ct-cache`) and offline CT import (`--ct-json`), scheduled baseline diff GitHub Action with optional Slack/webhook notification and example workflow, offline Shodan/Censys passive import (`mcpmap import`, `--shodan`, `--censys`), multi-engagement workspace (`mcpmap workspace`).
- Next: additional A2A registry seeds, OAuth flow metadata correlation, deeper CT provider coverage (for example certstream/CT log APIs), configurable TLS strength thresholds.

See [CHANGELOG.md](CHANGELOG.md).

## Project layout

```text
mcpmap/
├── cmd/mcpmap/             # CLI
├── internal/
│   ├── scope/              # authorization scope, URL/domain/CIDR guards, expiry
│   ├── discover/           # CT/DNS/fixture discovery, CT cache, candidate generation
│   ├── importer/           # offline Shodan/Censys/CT JSON export parsers
│   ├── probe/              # limiter, audit JSONL, safe HTTP/MCP/A2A/OAuth/TLS chain probes
│   ├── inventory/          # inventory format, deterministic save/load, baseline diff, TLS helpers
│   ├── risk/               # ASM-001 … ASM-010 findings
│   ├── workspace/          # multi-engagement workspace index and status
│   ├── report/             # text, JSON, Markdown, HTML renderers
│   ├── schemacheck/        # stdlib JSON Schema validator + schema tests
│   ├── selftest/           # offline doctor using local dummy servers
│   └── version/
├── action.yml              # composite GitHub Action: scheduled baseline diff (+ Slack/webhook)
├── Formula/mcpmap.rb       # Homebrew formula (repository doubles as a tap)
├── bucket/mcpmap.json      # Scoop manifest (repository doubles as a bucket)
├── packaging/winget/       # winget singleton manifest (manual submission)
├── schemas/                # published JSON Schema (mcpmap.inventory.v1) + example
├── scripts/                # build-release.sh, make-sbom.py, update_packaging.py, action/diff.mjs, action/test-action.py
├── examples/               # offline plan scope + passive fixture + synthetic Shodan/Censys/CT exports
├── docs/                   # scope, safety, findings, tls-analysis, workspace, audit-log schema
└── .github/workflows/      # ci (incl. action-test), release (attest + cosign), codeql, scorecard, scheduled-diff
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
