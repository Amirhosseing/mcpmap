# Changelog

All notable changes to MCPMap are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Repository CODEOWNERS, issue/PR templates, CITATION.cff and comparison documentation.

## [0.6.0] - 2026-12-27

### Added

- **Richer TLS chain analysis** (active probes only; read-only, still behind the double opt-in): the prober now parses the full presented certificate chain (at most 12 certificates, wire order, leaf at index 0) into additive inventory fields `tls.chain[]` (subject, issuer, DNS/IP SANs, validity, key type/bits, signature algorithm, SHA-256 fingerprint, `is_ca`, `self_signed`, `expired`/`not_yet_valid`, `key_weak`/`signature_weak`, `signed_by_next`, `issuer_of_next`, `order_issue`), `tls.leaf_key_type`, `tls.leaf_key_bits`, `tls.leaf_signature_algorithm`, `tls.chain_valid`, `tls.chain_order_ok`, `tls.chain_verified_by` and canonical `tls.issues[]` tokens (`expired`, `not_yet_valid`, `expiring_soon`, `hostname_mismatch`, `self_signed`, `weak_key`, `weak_signature`, `missing_intermediate`, `chain_order`, `chain_invalid`, `chain_expired`, `chain_not_yet_valid`). Raw DER is never stored; TLS verification stays disabled for observation. Documented in [docs/tls-analysis.md](docs/tls-analysis.md).
- **New ASM rules `ASM-009` and `ASM-010`** (rule coverage is now 10/10 in `mcpmap doctor`, `detections`, README, tests and docs):
  - `ASM-009` Weak TLS key or signature algorithm in certificate chain (medium): leaf key below RSA 2048 / ECDSA 256, DSA/unknown key, SHA-1/MD5 leaf signature, or any presented chain certificate with a weak key or signature.
  - `ASM-010` Certificate expiring soon or hostname mismatch (medium; high for chain problems): leaf expiring ≤ 30 days, not yet valid, hostname mismatch, a chain certificate expiring/expired/not yet valid, or `missing_intermediate` / `chain_order` / `chain_invalid` / `chain_valid: false`. Expired leaves remain under `ASM-005` (high).
  - `ASM-005` evidence now also includes leaf key/signature and chain summary fields when present.
- **Bounded TTL CT cache** (`--ct-cache FILE`, `--ct-cache-ttl`, `--ct-cache-max` on `scan`/`plan`): JSON cache (`mcpmap.ct_cache/v1`) keyed by `(source, seed)`, default 512 entries (max 10,000), default TTL 24h. A live CT lookup checks the cache first (hit within TTL skips the third-party request); only names at or below the queried seed are stored; expired entries are pruned and oldest evicted on write; a corrupt, oversized (8 MiB) or unknown-schema cache is ignored with a warning. `--ct-cache` is written atomically.
- **Offline CT import** (`--ct-json FILE` on `scan`/`plan`/`import`): merges `{"entries":[{"name":...,"issuer":...,"not_before":...,"not_after":...}]}` into passive candidate discovery (scope-filtered, no CT API call), and caches the imported names under their seeds in `--ct-cache` for reuse by later runs.
- **Offline Shodan/Censys passive import**: new `mcpmap import --shodan FILE --censys FILE [--ct-json FILE] [--scope FILE] [--out text|json]` command, and `--shodan`/`--censys` flags on `scan`/`plan`. Reads local export files only (Shodan `matches[]` with `ip_str`/`port`/`hostnames`/`ssl.cert.names`/`http.path`; Censys `result.hits[]`/`hits[]`/`results[]` with `ip`/`name`/`services[].port`/`services[].tls.certificates.leaf.names`; arrays and JSON lines accepted). Every imported host is filtered through the scope, added as a `candidate` asset with `source` `shodan`/`censys`/`ct-import`, never resolved via DNS and never probed unless active mode is separately authorized. Exports are bounded (16 MiB, 20,000 records, 64 hostnames/record) and malformed documents fail closed.
- **Additive `sources` fields in `mcpmap.inventory/v1`**: inventory-level `sources[]` (passive channels used, e.g. `passive:fixture`, `import:shodan`) and asset-level `sources[]` (all evidence labels; imports that dedupe with discovered/imported candidates keep every label). JSON Schema and `internal/schemacheck` tests updated; older inventories remain valid.
- **Scheduled baseline diff GitHub Action** (`action.yml` + zero-dependency Node 20 runner `scripts/action/diff.mjs`): produces a fresh inventory with `mcpmap scan` inside an authorized scope file, compares it with a baseline inventory (`baseline-file` or the newest non-expired `mcpmap-baseline` artifact from the default branch) using `mcpmap diff --out json`, fails when `added > max-added` or `changed > max-changed`, writes a job summary and outputs, and optionally POSTs a Slack-compatible JSON summary to `webhook-url` with bounded retries and non-fatal warnings. `dry-run` reports the verdict but exits 0 and never posts. Default `mode: plan` sends zero target requests; `mode: active` only passes `--active` (mcpmap still requires `active_probing: true` in the scope). Without `binary` the action downloads the pinned release archive and verifies it against `checksums.txt`.
- **Example workflow** `.github/workflows/scheduled-diff.yml` (weekly cron + `workflow_dispatch`) running the action against the repository's synthetic offline demo scope and uploading the `mcpmap-baseline` artifact.
- **Action integration test** `scripts/action/test-action.py` (Python stdlib, loopback mock GitHub API + mock webhook + real binary; 9 scenario groups: no baseline, explicit baseline, threshold tolerance, artifact download, artifact download failure, dry-run, webhook 500 retries, `mode: active` with `active_probing: false` staying passive, error cases), run in CI's new `action-test` job.
- **Multi-engagement workspace**: `mcpmap workspace init DIR`, `add DIR --name ENG --scope FILE [--inventory FILE] [--audit FILE] [--signing-key-ref REF] [--notes TEXT]`, `list DIR [--json]` (scope validity, `active_probing` flag, asset/reachable counts, audit-chain verification, inventory timestamp) and `diff DIR --from A --to B [--out ...] [--public-key] [--require-signature]` (reuses the inventory diff). Each engagement keeps its own copied scope, optional inventory (+ `.sig`), audit log and signing-key reference; index paths are confined to the workspace directory (traversal and symlink escapes rejected); no network traffic. Documented in [docs/workspace.md](docs/workspace.md).
- **`--offline` flag** for `scan`/`plan` without a fixture: disables live CT and DNS calls so only seeds, explicit endpoints, imports and cached CT names are used.
- **Synthetic import fixtures**: `examples/shodan-export.json`, `examples/censys-export.json`, `examples/ct-import.json`.

### Changed

- **Distribution packaging**: added the Homebrew formula (`Formula/mcpmap.rb`), Scoop manifest (`bucket/mcpmap.json`), winget singleton manifest (`packaging/winget/Amirhosseing.MCPMap.yaml`, manual submission) and stdlib `scripts/update_packaging.py` (`--version`, `--checksums`, `--repo`, `--check`), plus a post-publish release-workflow step that commits refreshed manifests back to `main`. README now documents Homebrew, Scoop and `go install` installation.
- Version bumped to `0.6.0` (`internal/version`, README examples, `scripts/build-release.sh` default).
- `mcpmap doctor` self-test now also emits synthetic TLS observations for `ASM-009` (weak RSA-1024/SHA-1) and `ASM-010` (expiring certificate) and reports `rule coverage on self-test: 10/10` (8 assets, 11 findings, still 5 requests to local dummy servers).
- `mcpmap plan --save-inventory` example (`schemas/examples/passive-plan-inventory.json`) regenerated with the additive `sources` fields; asset `source` now merges evidence labels (`ct+fixture`).
- Discovery: candidate dedupe now merges sources/IPs instead of dropping later duplicates, and CT names returned for a seed are filtered to that seed (or its subdomains) before caching or use.
- README documents the new commands/flags, TLS chain analysis, the scheduled diff action, workspace, additive schema fields and updated limits/roadmap; `docs/SAFETY.md`, `docs/scope.md`, `docs/findings.md`, `docs/audit-log.md`, `schemas/README.md`, `SECURITY.md`, `CONTRIBUTING.md` updated for v0.6.0; CI `doctor` step label updated to 10/10.
- New internal packages: `internal/importer` (offline export parsers), `internal/workspace` (workspace index/status); new files `internal/discover/ctcache.go`, `internal/inventory/tls.go`, `internal/probe/tls.go`, `cmd/mcpmap/import.go`, `cmd/mcpmap/workspace.go`.

### Fixed

- Discovery: live CT names returned for a seed are now filtered to that seed or its subdomains before being cached or used, and a CT provider failure with imported/cached names available no longer discards them.
- `mcpmap scan`/`plan` no longer lose secondary evidence labels when candidates from different sources (fixture, CT, imports, explicit endpoints) share a URL; all labels are recorded in `source`/`sources`.
- Workspace path confinement resolves symlinks in the deepest existing ancestor of a path, so workspaces below symlinked directories (macOS `/var` → `/private/var`) or Windows 8.3 short names resolve correctly while traversal and out-of-workspace symlinks are still rejected.
- CI: the `test` job captures `go test -count=1 ./...` output and uploads it as an artifact when a runner fails.

### Tests

- Unit tests for the TLS chain analyzer using locally generated RSA/ECDSA certificates (complete chain with presented root, missing intermediate, out-of-order chain, weak key/signature on leaf and intermediate, expired/expiring/not-yet-valid/hostname mismatch, self-signed, chain cap, full TLS handshake through the prober).
- Unit tests for `ASM-009`/`ASM-010` positive and benign cases and rule count (10); CLI end-to-end active scan against a local TLS server presenting a weak chain, validating the inventory against the published schema.
- Unit tests for the CT cache (lookup/store/TTL, bounded eviction, persistence, corrupt/wrong-schema/oversized files, live mock `certspotter`/`crt.sh` hit/miss/expiry via a local rewrite transport) and CLI tests for `--ct-cache`/`--ct-json`/`--offline`.
- Unit tests for Shodan/Censys/CT parsers (shapes, invalid documents, bounds) and CLI tests for `mcpmap import`, `plan --shodan/--censys`, scope filtering, dedupe `sources`, and schema validation.
- Unit tests for the workspace (init/open/refusals, add/list/status, tampered audit detection, confinement and symlink escape, conventional inventory path) and CLI tests for `workspace init/add/list/diff` including signature enforcement.
- `internal/schemacheck` tests for the additive v0.6 fields and rejection of malformed values/unknown properties; inventory round-trip tests for `sources` and TLS chain fields.

## [0.5.1] - 2026-12-26

### Added

- **Release SBOMs**: `scripts/make-sbom.py` (Python stdlib only) generates a CycloneDX 1.5 JSON SBOM (`dist/<archive>.cdx.json`) for every release archive, hashing every regular file member, and rewrites `dist/checksums.txt` so it covers all archives and SBOMs.
- **Keyless release signing and verification**: the release workflow signs every archive, SBOM and `checksums.txt` with cosign (`*.sigstore.json` bundles via GitHub Actions OIDC) and verifies both build-provenance attestations (`gh attestation verify`) and signatures (`cosign verify-blob`) before publishing the GitHub Release.
- **Published inventory JSON Schema**: [`schemas/mcpmap.inventory.v1.schema.json`](schemas/mcpmap.inventory.v1.schema.json) (JSON Schema draft 2020-12, schema id `mcpmap.inventory/v1`), with [`schemas/README.md`](schemas/README.md), a deterministic example generated from the offline passive fixture, a stdlib-only validator in `internal/schemacheck`, and validation in `go test ./...`.
- **CodeQL and OpenSSF Scorecard** workflows (`.github/workflows/codeql.yml`, `.github/workflows/scorecard.yml`) with actions pinned to verified commit SHAs.
- **CI reliability**: the macOS test job now runs on `macos-15-intel`, CI uses `concurrency` to cancel superseded runs, and every job has a `timeout-minutes` bound.

### Fixed

- **Probe dial-time address guard**: scope validation now vets resolved IP addresses at dial time (`Scope.IPAllowed`, reused by `HostAllowed`, plus a guarded `DialContext` on the prober transport), so an allowed hostname that resolves or rebinds to metadata, loopback, private or link-local addresses cannot be contacted. Adds regression tests. (#1)

### Changed

- Version bumped to `0.5.1`.
- Release workflow now attests every archive, generated SBOM and `checksums.txt` with GitHub build provenance (`actions/attest-build-provenance`, keyless OIDC), active for v0.5.1 and later. Verify downloaded artifacts with `gh attestation verify <archive> --repo Amirhosseing/mcpmap`; see README "Verifying releases".
- README documents release verification (checksums, provenance attestations, cosign bundles), SBOMs, CodeQL/Scorecard and the published inventory schema; `SECURITY.md` and `CONTRIBUTING.md` updated for release artifacts and schema validation.

## [0.5.0] - 2026-12-22

### Added

- **Hash-chained audit logs**: every audit entry now includes `prev_hash` and `hash`. `prev_hash` is the previous entry's hash (fixed 64-zero genesis for entry 1); `hash` is lowercase hex SHA-256 over the canonical compact JSON of the entry without `hash` (sorted keys, includes `prev_hash`). Existing audit fields are unchanged. See [docs/audit-log.md](docs/audit-log.md).
- **`mcpmap audit verify <audit.jsonl>`** (alias `mcpmap verify-audit`): verifies the chain offline, reports the first broken entry (line, seq, reason such as `hash_mismatch`, `prev_hash_mismatch`, `seq_mismatch`, `genesis_mismatch`, `missing_field`, `malformed_entry`, `head_mismatch`, `count_mismatch`) and supports `--json`, `--expect-head` and `--expect-count` to detect tail truncation. Exit `0` valid, `1` broken/error.
- Audit appends continue an existing valid chain: `OpenAudit` verifies an existing log, resumes `seq`/`prev_hash`, and refuses to append to tampered or legacy pre-v0.5 unchained logs.
- **Opt-in strict signature enforcement** using existing Ed25519 `keygen`/`sign`/`verify` primitives:
  - `mcpmap diff --require-signature` (alias `--verify-signatures`) with `--public-key PUB` verifies detached `.sig` files for both inventories before loading; `--public-key` alone implies verification; `--baseline-sig`/`--current-sig` allow custom signature paths.
  - `mcpmap scan --require-signature` (alias `--verify-signatures`) with `--public-key PUB` requires a valid detached signature for any baseline (explicit `--baseline` or existing `--save-inventory` used as baseline) and, when `--save-inventory` is set, requires `--signing-key PRIVATE` to sign the saved output and verify it against the public key. Key parsing and key-pair matching are validated before any target traffic; all failures exit `1` closed.
  - `mcpmap scan --signing-key PRIVATE` signs `--save-inventory` output even without strict mode (writes `<file>.sig`).
  - New helpers in `internal/inventory`: `VerifyAndLoad`, `SaveAndSign`, `CheckKeyPair`.
- **Deterministic JSONL diff export**: `mcpmap diff --out jsonl` emits `mcpmap.diff_event/v1` lines: one `summary` event followed by `added`, `removed` and `changed` events sorted by URL.
- Version strings reported in HTTP `User-Agent`, MCP `initialize` `clientInfo` and `version` are now derived from the build version (`0.5.0`).
- Tests: audit chain fields/reopen/tamper matrix (payload edit, seq edit, reorder, leading/middle deletion, prev_hash edit, malformed/blank/legacy lines, tail truncation with head/count), CLI `audit verify`/`verify-audit`, JSONL diff determinism, signature enforcement on `diff` and `scan` (unsigned, half-signed, wrong key, tampered, mismatched keypair, fail-before-traffic), and inventory `VerifyAndLoad`/`SaveAndSign`/`CheckKeyPair`.

### Changed

- `docs/SAFETY.md` and `SECURITY.md` updated for hash-chained audit evidence, strict signature mode and remaining documented limits.
- README documents new commands/flags and updated roadmap.

## [0.4.0] - 2026-12-17

### Added

- Legacy MCP **HTTP+SSE transport handshake** (`internal/probe/mcp_sse.go`): GET `text/event-stream`, read the `endpoint` event, POST JSON-RPC `initialize`, `notifications/initialized` and paginated `tools/list` to the announced message endpoint, and read JSON-RPC responses from the event stream (or direct JSON responses). Still read-only: no `tools/call`.
- Scope option `transport: auto|streamable|sse` (default `auto`): `auto` tries Streamable HTTP first and falls back to SSE only when the initial POST returns 404/405/406 without a blocked redirect; `streamable` never opens an SSE stream; `sse` runs the legacy handshake directly. Invalid values fail scope validation.
- Safety for the SSE path: the announced endpoint must pass `URLAllowed`, stay `http(s)` with no userinfo and on the same origin as the scan URL; every GET/POST goes through the limiter, per-host/total budgets and JSONL audit; stream reads are bounded by event size, handshake timeout (`TimeoutSeconds`) and explicit cancellation; SSE probing uses a cloned transport with `ResponseHeaderTimeout` instead of the client-wide timeout that would abort long-lived streams.
- Tests for SSE handshake + tool pagination + audit counts, SSE auth-required handling, auto-mode fallback, transport validation, and redirect/scope blocking on both transports.

## [0.3.0] - 2026-12-17

### Added

- Detached Ed25519 signing for inventory JSON and audit JSONL files (`mcpmap.signature/v1`):
  - `mcpmap keygen --private PATH --public PATH` generates PKCS#8/PKIX PEM keys (refuses to overwrite existing files; private key mode 0600 on Unix).
  - `mcpmap sign <file> --key PRIVATE [--output SIG] [--now RFC3339]` writes `<file>.sig` containing key ID, signing time, filename, file SHA-256 and Ed25519 signature over raw bytes.
  - `mcpmap verify <file> --public-key PUBLIC [--sig FILE] [--json]` verifies digest and signature, failing on changed file, wrong key ID, unsupported schema/algorithm, missing or invalid signature.
- Unit and CLI tests covering key generation, overwrite refusal, inventory and audit-file signing/verification, custom signature paths, wrong keys, tampered files and invalid CLI usage.

## [0.2.0] - 2026-12-17

### Added

- `tools/list` pagination: MCPMap follows `nextCursor` for up to 5 pages (hard cap 200 tools total), sends the cursor in the JSON-RPC `params`, detects repeated cursors to avoid loops, and keeps every page behind the existing per-host/total budgets, rate limiter, scope checks and JSONL audit log.
- Pagination tests covering multi-page tool/annotation collection, cursor propagation, repeated-cursor loop protection, page-cap enforcement, audit request counts and the guarantee that no `tools/call` request is sent.

## [0.1.0] - 2026-12-17

Initial alpha release.

### Added

- Offline Go CLI `mcpmap` with `init-scope`, `plan`, `scan`, `diff`, `detections`, `doctor` and `version`.
- Authorization scope format (`mcpmap.scope/v1`) with hard gate on accepted written authorization, expiry, contacts, allowed domains/CIDRs, explicit endpoints, seeds, active-probing flag, request limits and passive settings.
- Passive-first discovery:
  - offline `--passive-fixture` mode (no network);
  - CertSpotter and crt.sh CT lookups for seeds;
  - DNS resolution (real resolver or fixture);
  - candidate generation for `/mcp`, OAuth protected-resource/authorization-server metadata and A2A agent cards.
- Double opt-in active mode (`active_probing: true` + `--active`, disabled by `--plan-only`) with:
  - global RPS pacing, per-host and total request budgets;
  - JSONL audit log for requests, errors and skipped limits;
  - scope checks on every URL and redirect; blocked link-local/metadata IPs; private IPs only with explicit CIDR + `allow_private_addresses`;
  - no proxy environment usage; no credentials/cookies.
- Safe read-only probes:
  - MCP JSON-RPC `initialize` + `tools/list` (no `tools/call` exists in the codebase);
  - authentication challenge/scheme detection;
  - A2A agent-card parser (skills, security schemes/requirements, capabilities);
  - OAuth metadata parser (issuer, authorization servers, scopes, registration endpoint, bearer methods);
  - TLS leaf certificate observation (version, cipher, subject/issuer, SANs, expiry, self-signed, hostname validity, SHA-256);
  - selected HTTP headers / server fingerprint.
- Inventory format (`mcpmap.inventory/v1`) with deterministic IDs/order, strict load/save, and baseline diff (added/removed/changed assets, tools, skills, auth state, TLS cert, versions).
- Eight ASM risk rules (`ASM-001` … `ASM-008`) covering unauthenticated MCP tool enumeration, high-impact tool names, plaintext HTTP, unauthenticated A2A skills, TLS issues, OAuth dynamic registration, new MCP/A2A assets and tool/skill/auth changes since baseline.
- Reports in text, JSON, Markdown and self-contained HTML with authorization context, mode, request/skip counts, findings, assets, hosts, diff and audit log reference.
- `mcpmap doctor` self-test using local dummy MCP/A2A/OAuth/TLS servers and a synthetic baseline; verifies 8/8 rule coverage without public network access.
- Unit/CLI tests for scope guards, discovery fixtures, probes/limits/redirect blocking, inventory/diff, risk rules and CLI flows.
- Docs: README, SAFETY, scope reference, findings reference, CONTRIBUTING, SECURITY and examples.

### Known limitations

- No CIDR range sweeping, port scanning, DNS brute-force or subdomain wordlists.
- Signatures are detached optional files (`keygen`/`sign`/`verify`); scan/diff do not automatically enforce them, and audit logs are not hash-chained.
- CT APIs are third-party and may rate-limit; fixture mode is deterministic/offline.
- Heuristic findings; unauthenticated tools/list does not imply tools are callable.

[Unreleased]: https://github.com/Amirhosseing/mcpmap/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/Amirhosseing/mcpmap/releases/tag/v0.6.0
[0.5.1]: https://github.com/Amirhosseing/mcpmap/releases/tag/v0.5.1
[0.5.0]: https://github.com/Amirhosseing/mcpmap/releases/tag/v0.5.0
[0.4.0]: https://github.com/Amirhosseing/mcpmap/releases/tag/v0.4.0
[0.3.0]: https://github.com/Amirhosseing/mcpmap/releases/tag/v0.3.0
[0.2.0]: https://github.com/Amirhosseing/mcpmap/releases/tag/v0.2.0
[0.1.0]: https://github.com/Amirhosseing/mcpmap/releases/tag/v0.1.0
