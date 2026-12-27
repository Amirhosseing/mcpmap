# Findings reference

MCPMap evaluates 10 risk rules (`ASM-001` … `ASM-010`) over the completed inventory and optional baseline diff. Findings are sorted by severity (critical → high → medium → low), rule ID, then asset URL. IDs are `ASM-00N-<8 hex>` derived from rule ID + asset URL.

Every finding includes: `id`, `rule_id`, `title`, `severity`, `asset_id`, `url`, `host`, `summary`, `evidence`, `recommendation`, `tags`. See `mcpmap detections --json` for machine-readable rule metadata.

## ASM-001 — MCP server enumerates tools without authentication

- **Severity:** high; **critical** when at least one high-impact tool is also exposed.
- **Trigger:** reachable asset with `kind: mcp`, `mcp.unauthenticated: true` and `len(mcp.tools) > 0`.
- **Meaning:** `initialize` and `tools/list` both returned results without credentials. The tool inventory (names, descriptions, hints) is exposed to unauthenticated clients.
- **False positives/limits:** some servers intentionally allow discovery while enforcing auth on `tools/call`; finding says "enumerates tools", not "tools are callable". If a tight `max_requests_per_host` prevents the `tools/list` request, the server is not marked unauthenticated.
- **Next:** require OAuth 2.1/Bearer or mTLS before `tools/list`; restrict network exposure to trusted gateways; verify tool-call authorization independently.

## ASM-002 — MCP server exposes high-impact tools

- **Severity:** medium (combined with ASM-001 unauth, ASM-001 becomes critical).
- **Trigger:** any tool whose name matches the high-impact pattern (`exec`, `shell`, `command`, `bash`, `terminal`, `run_`, `execute`, `eval`, `delete`, `remove`, `drop`, `destroy`, `write`, `upload`, `deploy`, `admin`, `sudo`, `passwd`, `credential`, `secret`, `fetch`, `http`, `browser`, `sql`, `query`, `database`, `db_`, `create`, `update`, `patch`, `refund`, `transfer`, `payment`, `file_write`) or has `annotations.destructiveHint: true`.
- **Meaning:** externally reachable MCP capability surface includes high-leverage operations.
- **False positives:** read-only tools with names like `fetch_url` still match; names are heuristics, not a code audit. `readOnlyHint: true` does not suppress the name match.
- **Next:** review necessity, enforce per-tool authorization and approval, split destructive tools to an internal-only server.

## ASM-003 — Plaintext HTTP AI endpoint

- **Severity:** medium.
- **Trigger:** reachable `mcp`, `a2a` or `oauth_metadata` asset with `http://` scheme on a non-loopback host.
- **False positives:** intentionally internal HTTP-only services; local lab targets on loopback are excluded.
- **Next:** serve HTTPS with a valid certificate; redirect or disable plaintext HTTP.

## ASM-004 — A2A agent card exposes skills without declared authentication

- **Severity:** high.
- **Trigger:** reachable `a2a` asset whose card lists at least one skill and has empty `securitySchemes` and empty `security` requirements.
- **Meaning:** the agent advertises callable skills without declaring an authentication scheme.
- **False positives:** authentication may be enforced by a gateway not declared in the card; absence of declaration is still a documentation and likely exposure gap.
- **Next:** declare and enforce OAuth2/API key security schemes; require auth on the A2A endpoint before exposing skills.

## ASM-005 — TLS certificate issue on AI endpoint

- **Severity:** high for expired; medium for expiring within 30 days or hostname mismatch; low for self-signed only.
- **Trigger:** reachable HTTPS asset with any leaf-certificate issue observed from the connection:
  - `expired: true`
  - `days_until_expiry <= 30` (and not expired)
  - `hostname_valid: false` (leaf SAN does not match the probed host)
  - `self_signed: true` (raw subject equals raw issuer)
- **Evidence:** issues, NotAfter, issuer, first 16 hex chars of SHA-256 fingerprint. Since v0.6.0, when present it also includes `leaf_key`, `leaf_sig`, `chain_length`, `chain_valid`, `chain_order_ok`, `chain_verified_by` and `issues`.
- **Limits:** the finding covers leaf expiry, name mismatch and self-signed status. Chain trust is described by `chain_valid`/`chain_verified_by` and reported by ASM-010 (incomplete/out-of-order/invalid chains) and ASM-009 (weak keys/signatures); see [tls-analysis.md](tls-analysis.md). An expired self-signed cert is reported high.
- **Next:** install a valid CA-signed certificate for the exact hostname, automate renewal, remove self-signed certificates from external endpoints.

## ASM-006 — OAuth dynamic client registration advertised

- **Severity:** low.
- **Trigger:** reachable asset with parsed OAuth metadata containing a non-empty `registration_endpoint`.
- **Meaning:** the authorization server advertises dynamic client registration, which MCP clients may rely on. It is not a vulnerability by itself.
- **False positives:** many legitimate MCP OAuth deployments require DCR.
- **Next:** confirm DCR is required; if not, remove `registration_endpoint`. If required, enforce redirect URI validation, client limits, terms acceptance and abuse monitoring.

## ASM-007 — New MCP or A2A asset since baseline

- **Severity:** medium.
- **Trigger:** baseline comparison where a current asset URL is absent from the baseline and its kind is `mcp` or `a2a`. Candidates in plan/passive mode are never `reachable`, so they do not trigger this rule.
- **Meaning:** a previously unseen external AI surface appeared, which may be shadow AI or an unapproved deployment.
- **Next:** confirm ownership and business justification, verify authentication, register in the approved inventory or take it down.

## ASM-008 — MCP tools or A2A skills/auth changed since baseline

- **Severity:** high.
- **Trigger:** baseline comparison where a shared MCP/A2A asset has a change string starting with `tools_added`, `tools_removed`, `skills_added`, `skills_removed`, `auth_required` or `unauthenticated`.
- **Meaning:** the tool or skill inventory changed, or authentication state changed (for example auth removed). This is the rug-pull signal for trusted MCP/A2A servers.
- **False positives:** approved deployments also add tools; confirm against change records.
- **Next:** review exact changes, compare against approved change records, require auth, re-baseline only after approval.

## ASM-009 — Weak TLS key or signature algorithm in certificate chain

- **Severity:** medium.
- **Trigger:** reachable HTTPS asset whose TLS observation has a leaf key below the minimum (RSA < 2048 bits, ECDSA < 256 bits, DSA or unknown key type), a leaf signature algorithm using MD2/MD5/SHA-1 (`leaf_signature_algorithm`), or any presented non-leaf `tls.chain[]` entry with `key_weak: true` or `signature_weak: true` (or a SHA-1/MD5 signature algorithm name).
- **Evidence:** which key/signature is weak (for example `leaf public key RSA 1024 bits is below the minimum (RSA >= 2048 bits)`, `leaf signature algorithm SHA1-RSA is weak`, `chain[1] CN=Legacy Intermediate public key RSA 1024 bits is weak`), followed by the chain summary.
- **False positives/limits:** strength thresholds are fixed (RSA 2048, ECDSA 256); Ed25519 is never weak. The algorithm checked on a certificate is the one its issuer used to sign it. Only the first 12 presented certificates are evaluated.
- **Next:** re-issue the leaf and any weak intermediate/root with RSA ≥ 2048 (prefer RSA 3072/4096 or ECDSA P-256/P-384) and SHA-256 or stronger signatures; remove SHA-1/MD5 certificates from the chain.

## ASM-010 — Certificate expiring soon or hostname mismatch

- **Severity:** medium; **high** when the presented chain is incomplete (`missing_intermediate`), out of order (`chain_order`), invalid (`chain_invalid`), or an intermediate is expired / not yet valid (`chain_expired`, `chain_not_yet_valid`).
- **Trigger:** reachable HTTPS asset with any of:
  - leaf not expired and `days_until_expiry <= 30`, or leaf `not_yet_valid`;
  - `hostname_valid: false`;
  - a presented non-leaf `tls.chain[]` certificate expiring within 30 days, expired or not yet valid;
  - `tls.issues` containing `missing_intermediate`, `chain_order`, `chain_invalid`, `chain_expired` or `chain_not_yet_valid`;
  - `chain_valid: false` (reported even for imported inventories without the issue tokens).
- **Not triggered by:** an expired leaf alone — that is `ASM-005` (high). `ASM-010` still reports hostname/chain problems on such an asset.
- **Evidence:** the specific conditions (for example `leaf certificate expires within 30 days (...)`, `presented chain is missing an intermediate certificate`, `chain[1] CN=Short Intermediate expires within 30 days (...)`, `certificate does not match hostname mcp.example.test`), followed by the chain summary, issuer and SHA-256 prefix.
- **False positives/limits:** `missing_intermediate` is emitted when a chain does not connect to a self-signed root and does not verify against the **scanning host's** system trust store, so private CAs, private roots that are not presented, and minimal container CA bundles produce it. It is not proof of misconfiguration beyond what was presented. See [tls-analysis.md](tls-analysis.md).
- **Next:** install a certificate from a trusted CA for the exact hostname, send the full intermediate chain, automate renewal with at least 30 days of headroom.

## Baseline diff details

`inventory.DiffInventories` compares assets by URL and reports:

- Added / removed URLs.
- Changed: `kind`, `state`, `status`, MCP presence/tools/auth/server+protocol version, A2A presence/skills/security scheme count/version, OAuth presence/registration endpoint, TLS certificate SHA-256 (leaf; a chain change implies a leaf change).
- Only changes containing tool/skill/auth changes produce `ASM-008`; other diffs appear in the report `diff` section and `mcpmap diff` output. New TLS chain/key/lifecycle observations produce `ASM-005`/`ASM-009`/`ASM-010` on the current inventory, not `ASM-008`.

## Thresholds

`--fail-on critical|high|medium|low|none` (default `high`) controls exit code `2`. `none` always exits `0` after a successful scan. Plan/passive scans produce no findings.

## What these rules do not claim

- They do not prove a tool can be invoked, that an A2A skill is callable, or that data is exposed. They identify exposure surfaces that warrant authorized manual verification.
- They do not test authentication strength, token handling, injection, SSRF, authorization logic or rate limiting on target tools.
- They are not a substitute for cloud asset inventory, certificate transparency monitoring or an authenticated application assessment.
