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

## Passive CT cache (`--ct-cache FILE`)

`scan`/`plan --ct-cache FILE` (and `import --ct-json --ct-cache FILE`) read and
write a bounded JSON cache (`schema: mcpmap.ct_cache/v1`) of CT results:

```json
{
  "schema": "mcpmap.ct_cache/v1",
  "entries": [
    {"domain": "demo.test", "source": "certspotter", "names": ["mcp.demo.test"],
     "fetched_at": "2026-12-27T00:00:00Z", "expires_at": "2026-12-28T00:00:00Z"}
  ]
}
```

- Entries are keyed by `(source, seed domain)`. `source` is the configured CT
  provider (`certspotter`/`crt.sh`) for live lookups, or `ct-import` for names
  imported with `--ct-json`.
- `--ct-cache-ttl` (default `24h`) sets the lifetime of new entries;
  `--ct-cache-max` (default `512`, maximum `10000`) bounds the number of
  entries. On write, expired entries are pruned first and the oldest entries
  are evicted to stay within the bound.
- Live CT lookups check the cache first: a hit within TTL avoids the
  third-party request; a miss queries the provider and stores only names at or
  below the queried seed.
- A corrupt, oversized (8 MiB limit) or unknown-schema cache file is ignored
  with a warning and rebuilt on the next write. It never fails a scan.
- Cache hits are reported as `ct-cached`/`ct-import` evidence in `source`/`sources`.

## Offline CT import (`--ct-json FILE`)

`plan`/`scan --ct-json FILE` (and `mcpmap import --ct-json FILE`) merges
certificate-transparency names from a local JSON export into passive discovery
— no CT API is contacted for this input:

```json
{"entries": [{"name": "mcp.demo.test", "issuer": "CN=Demo CA",
              "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z"}]}
```

- Only `entries[].name` (and optional `dns_names[]`) are used; wildcards,
  IP literals and invalid names are ignored. The file is size-capped (16 MiB)
  and record-capped (20,000); unknown top-level fields are rejected.
- Names are filtered through the scope. Like fixture/CT names, they become
  candidates when they resolve (fixture `resolved` or DNS) and are cached under
  every seed they belong to when `--ct-cache` is set.
- In fixture mode no network call is made; with `--offline` live CT and DNS
  calls are disabled for `scan`/`plan` without a fixture.

## Offline Shodan / Censys imports (`--shodan FILE`, `--censys FILE`)

`scan`/`plan --shodan FILE --censys FILE` and `mcpmap import --shodan FILE --censys FILE`
read **offline export files** (no API calls) and add each in-scope service as a
candidate asset with `source` `shodan`/`censys`:

- **Shodan:** `{"matches":[{...}]}`, a bare array, or JSON lines. Uses
  `ip_str`, `port`, `hostnames`/`domains`, `ssl.cert.names` (or `ssl.names`),
  `http.path`. Records without hostnames fall back to the IP literal.
- **Censys:** `{"result":{"hits":[...]}}`, `{"hits":[...]}`, `{"results":[...]}`,
  a bare array, or JSON lines. Uses `ip`, `name`/`names`, `services[].port`,
  `services[].tls.certificates.leaf.names`.
- Default ports are omitted from URLs (`https://host/`). `https` is assumed
  when a port is 443 or TLS data is present, otherwise `http`.
- Hostnames outside `allowed_domains`/`allowed_cidrs` are skipped and counted.
  Imported services are never resolved via DNS and are only contacted in
  active mode with the normal double opt-in.
- Files are bounded (16 MiB, 20,000 records, 64 hostnames per record) and
  malformed documents fail with exit `1`.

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
