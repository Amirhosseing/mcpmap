# Changelog

All notable changes to MCPMap are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- **Distribution packaging**: added the Homebrew formula (`Formula/mcpmap.rb`), Scoop manifest (`bucket/mcpmap.json`), winget singleton manifest (`packaging/winget/Amirhosseing.MCPMap.yaml`, manual submission) and stdlib `scripts/update_packaging.py` (`--version`, `--checksums`, `--repo`, `--check`), plus a post-publish release-workflow step that commits refreshed manifests back to `main`. README now documents Homebrew, Scoop and `go install` installation.

### Planned

- CT cache, additional A2A registry seeds, richer TLS chain analysis.
- Scheduled baseline diffs, opt-in Slack/webhook alerts, optional Shodan/Censys passive import and multi-engagement workspace.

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

[Unreleased]: https://github.com/Amirhosseing/mcpmap/compare/v0.5.1...HEAD
[0.5.1]: https://github.com/Amirhosseing/mcpmap/releases/tag/v0.5.1
[0.5.0]: https://github.com/Amirhosseing/mcpmap/releases/tag/v0.5.0
[0.4.0]: https://github.com/Amirhosseing/mcpmap/releases/tag/v0.4.0
[0.3.0]: https://github.com/Amirhosseing/mcpmap/releases/tag/v0.3.0
[0.2.0]: https://github.com/Amirhosseing/mcpmap/releases/tag/v0.2.0
[0.1.0]: https://github.com/Amirhosseing/mcpmap/releases/tag/v0.1.0
