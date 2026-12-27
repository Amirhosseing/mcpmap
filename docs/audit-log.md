# Hash-chained audit log (unchanged fields + hash chain)

Active scans write one JSON object per line (JSONL) for every request, error,
skipped budget and scan start/complete event. Since v0.5.0 every entry is
hash-chained so modification, reordering or removal of entries can be detected
offline.

## Entry schema (JSONL; existing fields unchanged, `prev_hash`/`hash` appended)

Existing v0.1–v0.4 fields are unchanged. Two fields are appended:

| Field | Type | Notes |
|---|---|---|
| `seq` | integer | 1-based position in the chain, incremented by one per entry |
| `time` | string | RFC3339Nano UTC timestamp |
| `action` | string | `scan_start`, `http_request`, `http_error`, `skipped_limit`, `scan_complete` |
| `method` | string, optional | HTTP method |
| `url` | string, optional | Request URL |
| `host` | string, optional | Request host |
| `status` | integer, optional | HTTP status code |
| `bytes` | integer, optional | Response bytes read |
| `duration_ms` | integer, optional | Request duration |
| `note` | string, optional | Free-text note / limiter reason |
| `prev_hash` | string (always present) | `hash` of the previous entry; the fixed genesis value for entry 1 |
| `hash` | string (always present) | lowercase hex SHA-256 of the canonical entry payload |

Genesis `prev_hash` is 64 zero characters:

```text
0000000000000000000000000000000000000000000000000000000000000000
```

## Hash algorithm

For each entry:

1. Take the entry as a JSON object **without** the `hash` field. It includes
   `prev_hash` and all present payload fields.
2. Canonicalize it to compact UTF-8 JSON with object keys sorted
   lexicographically (byte order) and no insignificant whitespace. Strings use
   Go `encoding/json` escaping (`"`, `\`, control characters; `<`, `>`, `&` are
   escaped as `\u003c`, `\u003e`, `\u0026`; non-ASCII characters are emitted as
   UTF-8). Fields with empty/zero optional values are omitted, matching the
   written line.
3. `hash = lowercase_hex(SHA-256(canonical_bytes))`.

Equivalently, with the reference implementation:

```text
canonical = json.Marshal(map of all entry fields except "hash")
hash      = hex(sha256(canonical))
```

Because `prev_hash` is part of the hashed payload, changing any field breaks
that entry's `hash`, and every later entry's `prev_hash` no longer matches.

## Verifying

```sh
mcpmap audit verify audit.jsonl
mcpmap verify-audit audit.jsonl --json
mcpmap audit verify audit.jsonl --expect-head <64-hex-head> --expect-count 12
```

`--json` emits a `mcpmap.audit_verify/v1` document:

```json
{
  "schema": "mcpmap.audit_verify/v1",
  "path": "audit.jsonl",
  "ok": true,
  "entries": 12,
  "head": "<hash of last entry>"
}
```

On failure `ok` is `false`, `first_broken` reports the 1-based `line`, `seq`
(if parsed), `reason`, `expected`, `actual` and `detail`, and the command exits
`1`. Text output prints `FAIL: audit log <path>: line N (seq S): <reason>: ...`.

| Reason | Meaning |
|---|---|
| `malformed_entry` | line is not a JSON object, has unknown/invalid fields, a blank line, or a non-64-hex `hash`/`prev_hash` |
| `missing_field` | `prev_hash` or `hash` is absent (for example a pre-v0.5 unchained log) |
| `seq_mismatch` | `seq` is not `line` (entry deleted, duplicated or reordered) |
| `genesis_mismatch` | entry 1 has a `prev_hash` other than the fixed genesis value |
| `prev_hash_mismatch` | `prev_hash` does not equal the previous entry's `hash` |
| `hash_mismatch` | recomputed hash does not match `hash` (content modified) |
| `count_mismatch` | entry count differs from `--expect-count` |
| `head_mismatch` | last entry hash differs from `--expect-head` |

### Truncation and tail deletion

The chain detects removal of the first or any middle entry, reordering and
edits. Deleting entries from the **end** of a log leaves a shorter but
internally valid chain. To detect tail truncation, pin the expected head hash
and/or entry count (`--expect-head`, `--expect-count`), and/or sign the audit
log with `mcpmap sign audit.jsonl --key private.pem` and verify the detached
signature with a pinned public key (`mcpmap verify audit.jsonl --public-key
public.pem`). Detached signatures cover the exact file bytes, including its
length.

### Appending to an existing log

When an active scan opens an audit path that already has content, MCPMap
verifies the existing chain first and continues it (`seq` and `prev_hash` carry
on from the last entry). It refuses to append to a tampered log or to a legacy
pre-v0.5 unchained log; use a new `--audit` path for those, or archive them as
read-only historical evidence. Reusing the same path across runs produces one
continuous chain.

### Audit logs in workspaces and CI

- `mcpmap workspace add DIR --name ENG --scope FILE --audit audit.jsonl` copies
  the audit log into `DIR/ENG/audit.jsonl` unchanged. `mcpmap workspace list`
  re-verifies the hash chain of every registered audit log and reports
  `audit_entries`, `audit_valid`, `audit_head` (and `broken` in text output,
  with a warning naming the first broken entry). A broken chain is reported,
  never silently accepted.
- The baseline-diff action (`action.yml`) passes `audit-file` to `mcpmap scan
  --audit` only in `mode: active`; passive and plan modes send no requests and
  therefore write no audit entries. Audit entries are unchanged by v0.6.0:
  passive imports (`--shodan`, `--censys`, `--ct-json`), CT cache reads/writes
  and workspace operations make no target requests and are not audit events.
- Copying an audit log does not extend it; continue an engagement's chain by
  running `mcpmap scan --audit <workspace>/<ENG>/audit.jsonl ...` (the existing
  chain is verified and continued).
