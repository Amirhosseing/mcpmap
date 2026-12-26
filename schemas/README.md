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

## Validation

The schema is validated in CI by `go test ./...`:

- `internal/schemacheck` implements a small stdlib-only JSON Schema validator
  (supported keywords: `type`, `required`, `properties`, `items`, `enum`,
  `const`, `pattern`, `minimum`, `maximum`, `minLength`,
  `additionalProperties`, `anyOf`, `oneOf`, `$defs` and local `$ref`).
- `internal/schemacheck/schemacheck_test.go` validates the committed passive
  fixture example and the schema's constraints.
- `cmd/mcpmap/main_test.go` generates a fresh inventory from
  `examples/passive-fixture.json` with `mcpmap plan` and validates it against
  the published schema.

To validate locally:

```sh
go test ./internal/schemacheck ./cmd/mcpmap
```
