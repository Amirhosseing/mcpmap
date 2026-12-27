# TLS chain analysis

Since v0.6.0, active probes record the **full certificate chain presented by the
endpoint** and evaluate basic chain, key-strength and lifecycle properties. The
analysis is purely observational: the probe transport deliberately disables TLS
verification (`InsecureSkipVerify: true`) so self-signed, expired and private-CA
certificates can be fingerprinted instead of rejected, and no credentials are
ever sent. Nothing in this document means MCPMap "trusts" a certificate.

## Inventory fields (`asset.tls`, additive to the v0.1 fields)

| Field | Type | Meaning |
|---|---|---|
| `version`, `cipher`, `subject`, `issuer`, `dns_names`, `not_before`, `not_after`, `sha256`, `self_signed`, `expired`, `hostname_valid`, `days_until_expiry` | (unchanged) | Leaf-certificate summary, same meaning as before. |
| `leaf_key_type` | string | Leaf public key type: `RSA`, `ECDSA`, `Ed25519`, `DSA` or `unknown`. |
| `leaf_key_bits` | integer | Key size in bits (RSA modulus, EC curve size, 256 for Ed25519, DSA prime size). |
| `leaf_signature_algorithm` | string | Signature algorithm on the leaf as reported by Go's `x509` (for example `SHA256-RSA`, `ECDSA-SHA256`, `SHA1-RSA`, `PureEd25519`). This is the algorithm the **issuer** used to sign the leaf. |
| `chain[]` | array | Certificates in the order the server sent them (index 0 = leaf), at most 12 entries. Parsed metadata only; raw DER is never stored. |
| `chain_valid` | boolean | See "What `chain_valid` means". |
| `chain_order_ok` | boolean | `false` when a certificate's issuer is presented later in the chain instead of immediately next (out of order). |
| `chain_verified_by` | string | `system_roots` when the presented chain verifies against the host's trust store; `not_trusted` otherwise. |
| `issues[]` | array of strings | Canonical issue tokens, sorted: `expired`, `not_yet_valid`, `expiring_soon`, `hostname_mismatch`, `self_signed`, `weak_key`, `weak_signature`, `missing_intermediate`, `chain_order`, `chain_invalid`, `chain_expired`, `chain_not_yet_valid`. |

### `tls.chain[]` entries

| Field | Meaning |
|---|---|
| `index` | Position in the presented chain (0 = leaf). |
| `subject`, `issuer` | Distinguished names. |
| `dns_names`, `ip_addresses` | SAN entries of that certificate. |
| `not_before`, `not_after`, `days_until_expiry` | Validity window (RFC 3339) and whole days until expiry at observation time. |
| `key_type`, `key_bits` | Public key type and size. |
| `signature_algorithm` | Signature algorithm on that certificate. |
| `sha256` | Lowercase hex SHA-256 fingerprint of the DER certificate. |
| `is_ca`, `self_signed` | Basic constraints CA flag; raw subject equals raw issuer. |
| `expired`, `not_yet_valid` | Validity at observation time (omitted when false). |
| `signed_by_next` | For index `i < len-1`: `true` when the next presented certificate's subject is this certificate's issuer **and** the next certificate's key verifies this certificate's signature. Absent on the last entry. |
| `issuer_of_next` | `true` when this certificate's subject is the next certificate's issuer and this certificate's key verifies the next certificate's signature (expected `false` in a correctly ordered leaf→intermediate→root chain). |
| `order_issue` | Human-readable explanation when `signed_by_next` is false, for example `issuer is presented at index 2, not index 1` or `issuer presented next but signature invalid`. |
| `key_weak`, `signature_weak` | Weak key / weak signature flags for this certificate. |

## What `chain_valid` means

`chain_valid` is `true` when either:

1. the leaf verifies against the **host's system trust store** using the
   presented intermediates (the normal public-CA case where the root is not
   sent), or
2. the presented chain is **complete on its own**: the last certificate is a
   validly self-signed root, every link verifies, no certificate is out of
   order, every certificate is within its validity window, and every
   non-leaf certificate is a CA.

Hostname matching is reported separately (`hostname_valid`) and deliberately
does not influence `chain_valid`: a certificate for the wrong name is still a
cryptographically valid certificate. `chain_valid: false` means the presented
chain is incomplete, out of order, expired, or not anchored in a root the
scanner host trusts — it does **not** mean the endpoint is malicious.

`chain_verified_by: system_roots` records which of the two cases applied.
Private or internal CAs are expected to show `not_trusted`; a complete chain to
a presented private root still reports `chain_valid: true`.

## Issue tokens

| Token | Meaning |
|---|---|
| `expired` | Leaf `not_after` is in the past. |
| `not_yet_valid` | Leaf `not_before` is in the future. |
| `expiring_soon` | Leaf expires within 30 days (not set when already expired). |
| `hostname_mismatch` | Leaf SAN/CN does not match the probed host. |
| `self_signed` | Leaf subject equals issuer. |
| `weak_key` | Leaf or a presented non-leaf certificate has RSA < 2048 bits, ECDSA < 256 bits, DSA, or an unknown key type. |
| `weak_signature` | Leaf or a presented non-leaf certificate is signed with MD2, MD5 or SHA-1. |
| `missing_intermediate` | The presented certificates do not link up (or do not end in a self-signed root) and the chain does not verify against system roots. |
| `chain_order` | A certificate's issuer is presented later in the chain (out of order). |
| `chain_invalid` | The chain is untrusted and broken for another reason: invalid signature on a presented link, a non-CA intermediate, or an invalid intermediate validity window. |
| `chain_expired` / `chain_not_yet_valid` | A presented non-leaf certificate is outside its validity window. |

`missing_intermediate` is best-effort: a server that omits its root for a
private CA (or omits an intermediate) cannot be distinguished from a
misconfigured chain without out-of-band trust anchors. When the chain verifies
against system roots the token is never emitted, even though the root is
normally not presented.

## Findings

| Rule | Severity | Trigger |
|---|---|---|
| `ASM-005` (unchanged) | high for expired leaf; medium for expiring ≤ 30 days or hostname mismatch; low for self-signed only | Existing leaf lifecycle/name rule. Evidence now also includes leaf key/signature, chain length, `chain_valid`, `chain_order_ok`, `chain_verified_by` and `issues` when present. |
| `ASM-009` Weak TLS key or signature algorithm in certificate chain | medium | Leaf key below minimum, leaf signature SHA-1/MD5, or any non-leaf `chain[]` entry with `key_weak` / weak signature. |
| `ASM-010` Certificate expiring soon or hostname mismatch | medium; **high** when the presented chain is incomplete, out of order, invalid, or an intermediate is expired / not yet valid | Leaf expiring ≤ 30 days, leaf not yet valid, hostname mismatch, a non-leaf certificate expiring ≤ 30 days / expired / not yet valid, or `missing_intermediate` / `chain_order` / `chain_invalid` / `chain_expired` / `chain_not_yet_valid`. An **expired leaf** stays under `ASM-005` (high) and does not by itself trigger `ASM-010`. |

See [findings.md](findings.md) for the full rule reference.

## Limits

- At most 12 presented certificates are parsed and stored; a peer sending more
  gets the first 12 recorded (the handshake itself is bounded by Go's TLS
  stack and `limits.timeout_seconds`).
- Chain evaluation uses the scanning host's trust store (the OS root set the Go
  runtime loads). A container with a minimal CA bundle can report
  `missing_intermediate` for chains that verify on a developer workstation.
- Revocation (OCSP/CRL), certificate transparency inclusion, CAA, pinning and
  extended validation are **not** checked.
- Hostname matching is Go's `x509.Certificate.VerifyHostname` against the
  probed host (IP SANs for literal IPs; no CN fallback for DNS names).
- Key-strength thresholds are the current common minimums (RSA 2048, ECDSA
  256); they are not configurable.
- Imported inventories (Shodan/Censys/CT) never populate `tls`; only active
  probes observe certificates.
- `tls.issues` and the chain fields are only present when TLS was observed by an
  active probe; passive/plan inventories have no `tls` object.
