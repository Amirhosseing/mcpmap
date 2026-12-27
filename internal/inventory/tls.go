package inventory

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
)

// TLS chain issue identifiers stored in TLSInfo.Issues and per-certificate
// flags. They are stable, lower_snake_case tokens intended for automation.
const (
	TLSIssueExpired             = "expired"
	TLSIssueExpiringSoon        = "expiring_soon"
	TLSIssueHostnameMismatch    = "hostname_mismatch"
	TLSIssueSelfSigned          = "self_signed"
	TLSIssueWeakKey             = "weak_key"
	TLSIssueWeakSignature       = "weak_signature"
	TLSIssueMissingIntermediate = "missing_intermediate"
	TLSIssueNotYetValid         = "not_yet_valid"
	TLSIssueChainOrder          = "chain_order"
)

// TLSChainIssueOrder is the deterministic order used when serializing
// TLSInfo.Issues.
var TLSChainIssueOrder = []string{
	TLSIssueExpired,
	TLSIssueNotYetValid,
	TLSIssueExpiringSoon,
	TLSIssueHostnameMismatch,
	TLSIssueSelfSigned,
	TLSIssueWeakKey,
	TLSIssueWeakSignature,
	TLSIssueMissingIntermediate,
	TLSIssueChainOrder,
}

// WeakSignatureAlgorithm reports whether a certificate signature algorithm
// relies on MD2, MD5 or SHA-1.
func WeakSignatureAlgorithm(alg x509.SignatureAlgorithm) bool {
	switch alg {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	default:
		return false
	}
}

// PublicKeyTypeAndBits describes a certificate public key for inventory
// reporting. Unknown key types return ("unknown", 0).
func PublicKeyTypeAndBits(pub any) (string, int) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k == nil || k.N == nil {
			return "RSA", 0
		}
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return "ECDSA", 0
		}
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	case *dsa.PublicKey:
		if k == nil || k.P == nil {
			return "DSA", 0
		}
		return "DSA", k.P.BitLen()
	default:
		return "unknown", 0
	}
}

// WeakPublicKey reports whether a key type/size is below current minimums:
// RSA < 2048 bits, ECDSA < 256 bits (for example P-224), any DSA key, or an
// unknown/empty key.
func WeakPublicKey(keyType string, bits int) bool {
	switch keyType {
	case "RSA":
		return bits < 2048
	case "ECDSA":
		return bits < 256
	case "Ed25519":
		return false
	case "DSA":
		return true
	default:
		return true
	}
}

// SortTLSIssues returns issues in the canonical TLSChainIssueOrder, dropping
// duplicates and unknown tokens' duplicates. Unknown tokens are appended in
// lexical order after known ones.
func SortTLSIssues(issues []string) []string {
	if len(issues) == 0 {
		return nil
	}
	set := map[string]bool{}
	for _, s := range issues {
		if s != "" {
			set[s] = true
		}
	}
	var out []string
	for _, k := range TLSChainIssueOrder {
		if set[k] {
			out = append(out, k)
			delete(set, k)
		}
	}
	var rest []string
	for k := range set {
		rest = append(rest, k)
	}
	// stable lexical order for unknown tokens
	for i := 0; i < len(rest); i++ {
		for j := i + 1; j < len(rest); j++ {
			if rest[j] < rest[i] {
				rest[i], rest[j] = rest[j], rest[i]
			}
		}
	}
	return append(out, rest...)
}
