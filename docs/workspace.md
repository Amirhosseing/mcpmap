# Multi-engagement workspace

A workspace is a plain local directory that keeps several named engagements
side by side. Each engagement has **its own** authorization scope, inventory,
audit log and optional signing-key reference. Nothing is merged across
engagements: a scope from engagement A never authorizes anything in engagement
B, and `workspace` commands never send network traffic.

## Layout

```text
ws/
├── workspace.json              # index (schema mcpmap.workspace/v1)
├── ACME-2026/
│   ├── scope.yaml              # copy of the authorized scope given to `workspace add`
│   ├── inventory.json          # optional: copy of --inventory (plus .sig if present)
│   ├── inventory.json.sig      # optional detached signature (copied with the inventory)
│   └── audit.jsonl             # optional: copy of --audit
└── BETA-2027/
    └── scope.yaml
```

`workspace.json`:

```json
{
  "schema": "mcpmap.workspace/v1",
  "created_at": "2026-12-27T00:00:00Z",
  "engagements": [
    {
      "name": "ACME-2026",
      "scope_file": "ACME-2026/scope.yaml",
      "inventory_file": "ACME-2026/inventory.json",
      "audit_log_file": "ACME-2026/audit.jsonl",
      "signing_key_ref": "key:acme-1",
      "added_at": "2026-12-27T00:00:00Z",
      "notes": "optional free text"
    }
  ]
}
```

Engagement names are 1–64 characters of `A-Z a-z 0-9 . _ -`, may not start with
a dot, and are unique case-insensitively. Every path in the index is confined to
the workspace directory: `..` traversal, absolute paths outside the workspace
and symlinks resolving outside the workspace are rejected when the index is
read/used.

## Commands

```sh
mcpmap workspace init ws
mcpmap workspace add ws --name ACME-2026 --scope scope.yaml \
  --inventory inventory.json --audit audit.jsonl --signing-key-ref key:acme-1
mcpmap workspace add ws --name BETA-2027 --scope beta-scope.yaml
mcpmap workspace list ws [--json]
mcpmap workspace diff ws --from ACME-2026 --to BETA-2027 [--out text|json|jsonl|markdown] [--output FILE]
```

### `workspace init DIR`

Creates `DIR` and an empty `workspace.json`. Refuses a non-empty directory that
is not already a workspace, and refuses to overwrite an existing workspace.

### `workspace add DIR --name ENG --scope FILE [flags]`

| Flag | Meaning |
|---|---|
| `--name ENG` | Engagement name (required). |
| `--scope FILE` | Authorization scope file to copy to `DIR/ENG/scope.yaml` (required). The scope is copied verbatim; it is **not** re-authorized or modified. |
| `--inventory FILE` | Optional inventory JSON to copy to `DIR/ENG/inventory.json` (and `FILE.sig` to `inventory.json.sig` when present). A missing file is ignored. |
| `--audit FILE` | Optional audit JSONL to copy to `DIR/ENG/audit.jsonl`. |
| `--signing-key-ref REF` | Optional **reference only** (a key ID or a path). Key material is never copied into the workspace. |
| `--notes TEXT` | Optional free-text note. |

If the engagement directory already exists with other content it is left
untouched: an add only writes into a fresh `DIR/ENG/` directory and cleans up
after itself on failure.

### `workspace list DIR [--json]`

Read-only status per engagement:

- **scope**: validated with the same rules as `plan`/`scan` (authorization
  accepted, `authorized_by`, contacts, unexpired `valid_until`, scope rules).
  Invalid scopes are shown with the error and `scope_valid: false`.
- **active**: `opt-in` when the scope has `active_probing: true` (shown only as
  information; `list` never probes).
- **assets / reachable**: counts from the engagement's inventory (the index
  `inventory_file`, or the conventional `DIR/ENG/inventory.json` when the index
  does not list one).
- **audit / audit-chk**: entry count and hash-chain verification of the copied
  audit log (`ok` or `broken`; a broken log is also reported as a warning).
- **inventory**: generation timestamp (`generated_at`) or `none`.

`--json` emits `mcpmap.workspace_status/v1` with the same fields.

### `workspace diff DIR --from A --to B [flags]`

Loads engagement A's and engagement B's inventories and prints the same diff as
`mcpmap diff` (`--out text|json|jsonl|markdown`, `--output`). `--public-key` /
`--require-signature` verify the detached `.sig` files next to both copied
inventories and fail closed (exit `1`) when a signature is missing or invalid.

## What a workspace is not

- It is not an authorization mechanism: copying a scope into a workspace does
  not make it valid. Every `plan`/`scan` still validates the scope file it is
  given, and `workspace list` reports invalid or expired scopes.
- It does not merge scopes or assets, and `workspace diff` is a comparison of
  two separate inventories, not a combined attack surface.
- It does not sign or encrypt anything; use `mcpmap keygen`/`sign`/`verify` for
  signatures and keep the workspace directory on protected storage. Inventory,
  audit and scope files are confidential engagement data.
- It does not manage key material: `--signing-key-ref` is a label.
