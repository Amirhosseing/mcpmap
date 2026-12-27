# MCPMap JSON Schema

| Schema ID | File | Format |
|---|---|---|
| `mcpmap.inventory/v1` | [`mcpmap.inventory.v1.schema.json`](mcpmap.inventory.v1.schema.json) | JSON Schema draft 2020-12 |

The inventory schema describes the document written by
`mcpmap plan --save-inventory FILE` and `mcpmap scan --save-inventory FILE`
(and accepted as `--baseline` / `mcpmap diff` input). A deterministic example
produced from the offline passive fixture is committed at
[`examples/passive-plan-inventory.json`](examples/passive-plan-inventory.json).

## Versioning and compatibility

- The schema id is versioned in the document (`"schema": "mcpmap.inventory/v1"`).
  Breaking changes require a new id and a new schema file
  (`mcpmap.inventory.v2.schema.json`).
- Within `v1`, changes are additive: new optional fields may be added in later
  releases. Consumers should ignore unknown properties for forward
  compatibility.
- The Go loader (`internal/inventory.Load`) is strict and rejects unknown
  fields, so the published schema sets `additionalProperties: false` on
  object types to match the current v1 document exactly.
- `assets` is required; an empty inventory may serialize it as `null` (the
  schema accepts `null` or an array).

## Additive fields in v0.6.0

All v0.6.0 additions are optional; inventories written by v0.1–v0.5 remain
valid and the Go loader accepts both old and new documents.

| Location | Field | Type | Meaning |
|---|---|---|---|
| inventory | `sources` | array of strings | Passive channels used (for example `passive:fixture`, `passive:certspotter`, `passive:offline`, `import:shodan`, `import:censys`, `import:ct-json`). |
| asset | `sources` | array of strings | Every evidence label for the asset: `source` split on `+` plus import evidence merged when candidates deduped by origin (for example `["censys","shodan"]`). |
| asset.tls | `leaf_key_type`, `leaf_key_bits`, `leaf_signature_algorithm` | string, integer ≥ 0, string | Leaf public key type/size and signature algorithm. |
| asset.tls | `chain` | array of `tlsCert` | Presented certificates in wire order (index 0 = leaf, at most 12). |
| asset.tls | `chain_valid` | boolean | Chain verifies against system roots or forms a complete self-signed chain. |
| asset.tls | `chain_order_ok` | boolean | No certificate's issuer appears later in the chain than the next position. |
| asset.tls | `chain_verified_by` | string | `system_roots` or `not_trusted`. |
| asset.tls | `issues` | array of strings | Canonical issue tokens (`expired`, `not_yet_valid`, `expiring_soon`, `hostname_mismatch`, `self_signed`, `weak_key`, `weak_signature`, `missing_intermediate`, `chain_order`, `chain_invalid`, `chain_expired`, `chain_not_yet_valid`). |

`tlsCert` requires `index`, `subject`, `issuer`, `not_before`, `not_after`,
`sha256` (64 lowercase hex chars), `is_ca`, `self_signed` and
`days_until_expiry`; all other fields (`dns_names`, `ip_addresses`, `key_type`,
`key_bits`, `signature_algorithm`, `expired`, `not_yet_valid`,
`signed_by_next`, `issuer_of_next`, `order_issue`, `key_weak`,
`signature_weak`) are optional. Raw certificate DER/PEM is never part of the
schema. See [../docs/tls-analysis.md](../docs/tls-analysis.md).

## Validation

The schema is validated in CI by `go test ./...`:

- `internal/schemacheck` implements a small stdlib-only JSON Schema validator
  (supported keywords: `type`, `required`, `properties`, `items`, `enum`,
  `const`, `pattern`, `minimum`, `maximum`, `minLength`,
  `additionalProperties`, `anyOf`, `oneOf`, `$defs` and local `$ref`).
- `internal/schemacheck/schemacheck_test.go` validates the committed passive
  fixture example, the schema's constraints, the additive v0.6 fields
  (`sources`, `tls.chain[]`, `tls.chain_valid`, `tls.issues[]`) and that
  malformed values / unknown properties are rejected.
- `cmd/mcpmap/main_test.go` generates fresh inventories with `mcpmap plan`
  (offline passive fixture), `mcpmap plan --shodan/--censys` (imports) and
  `mcpmap scan --active` against a local TLS server presenting a weak chain,
  and validates each against the published schema.

To validate locally:

```sh
go test ./internal/schemacheck ./cmd/mcpmap
```
