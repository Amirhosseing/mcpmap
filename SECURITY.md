# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.6.x | Yes (alpha) |
| 0.1.x–0.5.x | No (superseded) |
| < 0.1 | No |

MCPMap is alpha software. Fixes are applied to the latest release and `main`.

## Release integrity

Release assets include a CycloneDX 1.5 SBOM per archive (`*.cdx.json`), GitHub build-provenance attestations, and keyless cosign signature bundles (`*.sigstore.json`), including for `checksums.txt`. Before running a downloaded archive, verify it:

```sh
sha256sum -c checksums.txt --ignore-missing
gh attestation verify <archive> --repo Amirhosseing/mcpmap
cosign verify-blob --bundle <archive>.sigstore.json \
  --certificate-identity "https://github.com/Amirhosseing/mcpmap/.github/workflows/release.yml@refs/tags/<tag>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com <archive>
```

See [README.md](README.md#verifying-releases) for a concrete example and the list of signed artifacts.

## Reporting a vulnerability

Please **do not open a public issue** for security vulnerabilities.

Use GitHub's private vulnerability reporting for this repository (**Security → Advisories → Report a vulnerability**). If unavailable, contact the maintainer through the GitHub profile linked in the repository sidebar.

Include:

- Affected version/commit and OS.
- Vulnerability description and impact.
- Minimal reproduction using a synthetic scope and local `httptest` server or fixture (no real targets, credentials or audit logs).
- Whether the issue affects scope validation, discovery, imports, probing, rate limiting, audit logging, inventory/diff, risk rules, reports, workspace handling, the GitHub Action or CI.

You can expect acknowledgment within a few days and a coordinated disclosure timeline after triage.

## In scope

- Scope bypass: requests, redirects or candidate probing outside `allowed_domains`/`allowed_cidrs`.
- Authorization gate bypass: plan/passive or unauthorized/expired scope causing target traffic.
- Missing or bypassed rate/budget limits, or active probes without audit entries.
- Any code path that sends `tools/call` or another state-changing/exploit request.
- Prober following out-of-scope redirects, using proxy env vars, or leaking credentials/cookies.
- Audit log injection/tampering, signature enforcement bypass (`--require-signature`/`--public-key` in `scan`/`diff`/`workspace diff`), or hash-chain verification false positives/negatives (edits, reordering, leading/middle deletion). Unsafe report output (HTML XSS from target-controlled fields).
- Panics/unbounded resource use from crafted HTTP responses, agent cards, OAuth metadata, TLS certificate chains, fixtures or Shodan/Censys/CT export files within the documented limits (16 MiB export / 20,000 records / 12 presented certificates; 8 MiB CT cache / `--ct-cache-max` entries).
- Import handling: an imported Shodan/Censys/CT host escaping the scope filter, being contacted in passive/plan mode, or a crafted export/cache file causing path traversal, code execution or unbounded memory use.
- Workspace handling: path traversal or symlink escape from a crafted `workspace.json`, an engagement writing outside the workspace, or key material being copied by `workspace add`.
- The baseline-diff action: webhook or GitHub API calls with attacker-controlled URLs, unbounded retries, secret/token leakage in logs, or `dry-run` still posting the webhook.
- CI supply-chain issues in this repository's workflows.

## Out of scope

- False positives/negatives due to heuristic rules (open a normal issue for tuning), including `missing_intermediate` caused by private CAs or a minimal host CA bundle.
- Exposure findings produced from targets outside an authorized engagement.
- Vulnerabilities in third-party MCP/A2A servers discovered by using MCPMap (report to the asset owner; do not exploit).
- Accuracy or freshness of third-party Shodan/Censys/CT export data that a user supplies.
- Documented limitations: no Shodan/Censys API client (offline exports only), no CT log streaming, TLS revocation/CT-inclusion/CAA/pinning checks not performed, fixed key-strength thresholds, tail truncation of an unsigned/unpinned audit log is not detectable by the hash chain alone, workspace commands are not locked for concurrent use, and the scheduled-diff workflow's GitHub API/Slack paths are only exercised in real GitHub Actions.

## Safe harbor

We will not pursue legal action against researchers who make a good-faith effort to avoid privacy violations, service interruption and unauthorized target traffic while testing this project. Use only local test servers and synthetic scopes when researching MCPMap itself.
