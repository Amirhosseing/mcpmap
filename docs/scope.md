# Scope reference

A scope file is YAML (JSON is accepted by the YAML parser) validated before every command. Unknown fields are rejected. Generate a template with:

```sh
mcpmap init-scope --output scope.yaml
```

## Full example

```yaml
schema: mcpmap.scope/v1
engagement: ACME-2026-12
authorization:
  accepted: true
  authorized_by: "Jane Doe, CISO"
  valid_until: "2027-03-31"          # YYYY-MM-DD (through end of UTC day) or RFC3339
  contacts: ["security@example.com", "soc@example.com"]
  notes: "External MCP/A2A discovery approved under ticket SEC-1234."
allowed_domains: ["example.com"]
allowed_cidrs: ["203.0.113.0/24"]
allow_private_addresses: false
endpoints:
  - url: "https://mcp.example.com/mcp"
    kind: "mcp"                      # mcp | a2a | oauth_metadata | omitted (inferred)
  - url: "https://agent.example.com/.well-known/agent-card.json"
    kind: "a2a"
seeds: ["example.com"]
active_probing: false
transport: auto                      # auto | streamable | sse (MCP transport; default auto)
limits:
  requests_per_second: 2
  max_requests_per_host: 6
  max_total_requests: 100
  timeout_seconds: 5
  max_response_bytes: 65536
passive:
  ct: true
  dns: true
  ct_source: certspotter             # certspotter | crt.sh | fixture
```

## Authorization

| Field | Required | Notes |
|---|---|---|
| `schema` | yes | Must be `mcpmap.scope/v1` |
| `engagement` | yes | Engagement/ticket identifier shown in reports and audit entries |
| `authorization.accepted` | yes | Must be `true`; `false` or missing fails validation |
| `authorization.authorized_by` | yes | Name/role of the person who authorized testing |
| `authorization.valid_until` | yes | Date/datetime; scan/plan commands fail after expiry |
| `authorization.contacts` | yes | At least one contact; the first is included in the HTTP `User-Agent` |
| `authorization.notes` | no | Free-text approval context |

## Targets

| Field | Notes |
|---|---|
| `allowed_domains` | Lowercase domains; matches the domain itself and any subdomain. Entries with `*`, schemes, paths, ports or IPs are rejected. |
| `allowed_cidrs` | CIDRs used to authorize literal IP endpoints. **CIDRs are not enumerated**: no host discovery, port sweep or range scanning happens. |
| `allow_private_addresses` | Must be `true` to probe loopback/private IP literals. Link-local, metadata (for example `169.254.169.254`), multicast and unspecified IPs are always blocked. |
| `endpoints[].url` | Absolute `http://` or `https://` URL within the allowed domains/CIDRs. Userinfo is rejected. |
| `endpoints[].kind` | `mcp`, `a2a`, `oauth_metadata`, or omitted/auto (inferred from `/mcp`, `/sse`, `agent-card`, `oauth` path hints). |
| `seeds` | Domains used as CT/DNS starting points. Each seed must be inside `allowed_domains`. If omitted, `allowed_domains` are used as seeds. |
| `active_probing` | Must be `true` **and** `--active` passed for probes to run. `false` keeps the scan passive/planning even with `--active`. |
| `transport` | Optional MCP transport mode: `auto` (default: Streamable HTTP first, legacy SSE fallback only on a 404/405/406 for the initial POST), `streamable` (Streamable HTTP only), `sse` (legacy HTTP+SSE handshake directly). Any other value fails validation. |

## Limits

| Field | Default | Meaning |
|---|---:|---|
| `requests_per_second` | 2 | Global and per-host pacing interval (`1s / RPS`). Integer or fractional. |
| `max_requests_per_host` | 6 | Total request budget per host (not per path). A discovered host has 5 candidate paths plus optional `tools/list`, so 6 lets a `/mcp` candidate finish `initialize` and the first `tools/list` page. Additional `tools/list` pagination pages (up to 5) need extra budget; otherwise they are skipped and audited. |
| `max_total_requests` | 100 | Total active requests across the whole scan. Once exhausted, remaining candidates are recorded as `blocked` with budget audit entries. |
| `timeout_seconds` | 5 | Per-request HTTP client timeout. |
| `max_response_bytes` | 65536 | Maximum response body bytes read; larger bodies are truncated and noted in the audit log. |

All limits must be positive. Requests refused by the limiter are logged as `skipped_limit` in the audit log and counted in `summary.skipped_requests`.

## Passive discovery

| Field | Default | Meaning |
|---|---|---|
| `ct` | true | Query the CT source for hostnames under seeds |
| `dns` | true | Resolve hostnames with the system resolver (skipped for `--passive-fixture`) |
| `ct_source` | certspotter | `certspotter` (`api.certspotter.com`), `crt.sh` (`crt.sh`) or `fixture` |

`--passive-fixture FILE` overrides CT/DNS network calls with deterministic offline data. The fixture schema:

```json
{
  "certificates": [{"domain": "mcp.demo.test", "issuer": "CN=Demo CA", "not_before": "", "not_after": ""}],
  "resolved": {"mcp.demo.test": ["203.0.113.10"]},
  "hostnames": ["extra.demo.test"]
}
```

- Certificate domains, resolved keys and hostnames are filtered through the same scope rules.
- Wildcard names (`*.demo.test`) are ignored.
- Hostnames with no IPs in `resolved` are skipped with a warning.
- Explicit `endpoints` are always added even when passive discovery finds nothing.

## Validation errors you may see

| Error | Fix |
|---|---|
| `authorization.accepted must be true` | Obtain authorization and set `accepted: true` |
| `authorization expired on …` | Renew the engagement and update `valid_until` |
| `host "…" is outside allowed_domains` | Add the exact domain or remove the endpoint/seed |
| `IP … is private/loopback; set allow_private_addresses: true and add it to allowed_cidrs` | Only for authorized internal/lab targets |
| `IP … is link-local/metadata/multicast and always blocked` | Not a valid external ASM target |
| `limits must all be positive` | Fill in all five limit fields |
| `seed "…" is not within allowed_domains` | Seeds must be inside `allowed_domains` |

## Mode precedence

1. `--plan-only` → `plan`: discovery + candidate inventory only, never probes (even if `--active` and `active_probing: true`).
2. Else if scope `active_probing: true` and CLI `--active` → `active`: probes run with audit log.
3. Else → `passive`: discovery + candidate inventory only; no target requests.

Warnings are emitted when `--active` is ignored and the choice is included in reports (`mode`, `scope.active_probing_requested`, `scope.active_probing_performed`).
