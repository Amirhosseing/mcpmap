# Safety model and authorized-use policy

MCPMap is an external attack surface discovery tool. Its value depends on being used **only** on assets you are explicitly authorized to assess, and its design assumes every target is hostile until proven otherwise.

## Non-negotiable safety properties

| Property | Enforcement |
|---|---|
| Written authorization required | Scope validation rejects missing `authorization.accepted`, `authorized_by`, `contacts` or expired `valid_until`. |
| Passive-first | `plan` and `scan` without `--active` make **zero** target requests. |
| Double opt-in | Active probes require `active_probing: true` in the scope **and** `--active` on the CLI, and are ignored with `--plan-only`. |
| Scope-bound URLs | Every request URL and redirect target is validated against `allowed_domains`/`allowed_cidrs`. |
| No metadata/private scanning by default | Link-local/metadata/multicast IPs are always blocked. Loopback/private IPs require `allow_private_addresses: true` and a matching allowed CIDR. |
| No CIDR sweeping | CIDRs only authorize literal IP endpoints; MCPMap never enumerates ranges or ports. |
| Read-only probes | Only MCP `initialize`/`tools/list`, well-known `GET`s and fingerprint `GET`s exist. No `tools/call`, no writes, no exploitation, no auth bypass, no fuzzing. |
| Rate and budget limits | Global RPS pacing plus per-host and total request caps; body size and timeout caps. Refusals are audited. |
| Auditable | Active mode writes a hash-chained JSONL audit entry for every request/error/skipped limit, references the log in the report, and `mcpmap audit verify` detects edits, reordering and removed entries (tail truncation requires a pinned head/count or detached signature). |
| Optional strict integrity | `--require-signature` with a pinned Ed25519 public key verifies signed baselines/inputs and signed outputs, failing closed before target traffic. Off by default. |
| No proxy surprises | The HTTP transport ignores proxy environment variables. |
| No credentials | No auth headers/cookies; requests are unauthenticated like any external observer. |
| Offline passive imports only | `mcpmap import --shodan/--censys/--ct-json`, `plan/scan --shodan/--censys/--ct-json` and `--ct-cache` read **local files only**; MCPMap has no Shodan/Censys API client and makes no third-party API calls for imports. Imported hosts are filtered through the scope, added as `candidate` assets only, and are never resolved or contacted unless active mode is separately authorized. |
| Bounded, validated inputs | Export files are size-capped (16 MiB), record-capped (20,000), name-validated and parsed with Go `encoding/json` only. The CT cache is size-capped (8 MiB) and entry-capped (`--ct-cache-max`, default 512, hard max 10,000); a corrupt or oversized cache is ignored with a warning. |
| Passive CT cache | `--ct-cache FILE` stores only hostnames returned by the configured CT source (or imported with `--ct-json`) per seed, with a TTL (`--ct-cache-ttl`, default 24h); names outside the seed are dropped before caching. A cache hit avoids the third-party CT request; it never widens scope. |
| TLS chain analysis is observational | The full presented chain is parsed and described, never trusted: TLS verification stays disabled on the probe transport, raw DER is not stored, at most 12 certificates are recorded, and `chain_valid` means "consistent with system roots or a complete self-signed chain", not "trusted for this host". |
| Scheduled diff action stays passive by default | `action.yml` defaults to `mode: plan` (zero target requests). `mode: active` only adds `--active`; mcpmap itself still requires `active_probing: true` in the scope file. `dry-run` suppresses the webhook and always exits 0; webhook delivery has bounded retries and is non-fatal. |
| Workspaces keep engagements separate | `mcpmap workspace` commands never merge scopes or inventories across engagements, confine all index paths to the workspace directory, never copy signing key material, and send no network traffic. |

## What "active" means here

Even with `--active`, MCPMap is intentionally narrow:

- It sends `POST initialize` and `POST tools/list` JSON-RPC requests with a fixed client identity (`mcpmap`), no credentials and no tool invocation.
- It `GET`s well-known agent-card and OAuth metadata paths.
- It inspects the HTTP response (status, selected headers, the TLS handshake: protocol/cipher and the full presented certificate chain parsed into metadata) and limited JSON metadata.
- It does **not** call `tools/call`, does not submit forms, does not attempt default credentials, does not fuzz parameters, does not test injection, does not follow out-of-scope redirects, and does not download large bodies (response cap in scope limits).

An MCP server answering `tools/list` without credentials is reported as **unauthenticated tool enumeration**, not as "anyone can execute tools". Call-time authorization must be validated manually under a separate authorized test plan.

## Scope hygiene

1. Get written authorization from the asset owner or your own organization's security leadership. Record who authorized the engagement in `authorized_by` and set a realistic `valid_until`.
2. Put only owned/authorized domains in `allowed_domains`. Do not list a parent domain unless every subdomain is in scope.
3. Prefer explicit `endpoints` for production-sensitive environments so only named URLs are touched.
4. Run `mcpmap plan` first. Review `hosts`, `assets` and candidate paths. Remove anything unexpected from scope before using `--active`.
5. Start with conservative limits (`requests_per_second: 1–2`, `max_requests_per_host: 6`, modest `max_total_requests`).
6. Use a dedicated audit path per engagement and archive the audit log with the report and inventory.
7. Coordinate contacts so target owners recognize the `User-Agent` (`MCPMap/<version> (authorized-security-research; contact: <first contact>)`).

## Passive imports (Shodan / Censys / CT JSON)

- `mcpmap import` and the `--shodan`, `--censys`, `--ct-json` flags on `plan`/`scan` accept **offline export files** that you obtained separately. MCPMap does not query Shodan, Censys or any CT API on your behalf for these flags.
- Every imported hostname/IP is checked against `allowed_domains`/`allowed_cidrs`; out-of-scope entries are skipped and counted. Without `--scope` (on `import` only) nothing is filtered — use that output as a review list, not as an authorization.
- Imported records become `candidate` assets with `source`/`sources` set to `shodan`, `censys` or `ct-import`. They are not resolved via DNS and are only contacted in active mode (double opt-in) when they are inside the authorized scope.
- An import is third-party evidence that may be stale or wrong. Confirm ownership before adding it to scope.

## Scheduled diffs and webhooks

- `.github/workflows/scheduled-diff.yml` runs the bundled action against the repository's synthetic offline demo scope; no target traffic is generated. For a real engagement keep the scope file private, start in `mode: plan`, review the candidate inventory, and only then consider `mode: active` with `active_probing: true`.
- `webhook-url` sends a Slack-compatible JSON POST containing asset URLs from the inventory. Only configure it for a destination approved to receive engagement data. Delivery failures never fail the job; use `dry-run: true` to inspect the payload without sending it.
- The downloaded baseline artifact is untrusted input: it is parsed as JSON, bounded (64 MiB extracted), and only used as diff input.

## Out-of-scope / prohibited uses

- Scanning domains or IPs you do not own or have written permission to test.
- Adding features that call MCP tools, exploit vulnerabilities, bypass authentication, brute-force endpoints, or evade scope/rate limits.
- Using the tool to build a mass internet-wide map of MCP servers. Use a dedicated internet-measurement research framework with appropriate legal/ethical review instead.
- Hiding the tool's identity or routing traffic through proxies you do not control. The transport deliberately ignores proxy environment variables.

## Handling findings and data

- Reports, inventories and audit logs can reveal internal naming, server versions, certificate SANs and chain subjects, tool names and A2A skills. Treat them as confidential client data. The CT cache (`--ct-cache`) stores discovered hostnames and workspaces copy scope/inventory/audit files, so protect both accordingly.
- Share findings with asset owners through the engagement's agreed channel. Do not post real target data in public issues or discussions.
- Do not attempt to invoke an exposed high-impact MCP tool just because it is enumerable. Report it and let the owner authorize any further validation.
- Follow the engagement's data retention and destruction policy.

## Incident/abuse contact

If you believe MCPMap was used against you without authorization, contact the maintainer through the GitHub profile linked in the repository sidebar. Include the audit log `User-Agent`/contact if available.
