package probe

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/Amirhosseing/mcpmap/internal/inventory"
)

// maxPresentedChainCerts bounds how many certificates from a presented TLS
// chain are parsed and stored (a hostile peer could otherwise stream many).
const maxPresentedChainCerts = 12

// tlsInfo builds the inventory TLS observation from a completed TLS handshake.
//
// TLS verification is intentionally disabled on the probe transport (see
// NewProber), so the presented chain is parsed and described, never trusted.
// ChainValid reports whether the presented certificates form a cryptographically
// consistent chain: either the chain verifies against the host's system trust
// store (root not sent by the server, which is the normal public-CA case), or
// the presented certificates build, in order, to a presented self-signed root
// with valid signatures, validity dates and CA constraints. It is NOT a
// statement that the endpoint's certificate is trusted for the scanned host.
func tlsInfo(state *tls.ConnectionState, host string, now time.Time) *inventory.TLSInfo {
	if state == nil || len(state.PeerCertificates) == 0 {
		return nil
	}
	leaf := state.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	keyType, keyBits := inventory.PublicKeyTypeAndBits(leaf.PublicKey)
	info := &inventory.TLSInfo{
		Version:       tlsVersionName(state.Version),
		Cipher:        tls.CipherSuiteName(state.CipherSuite),
		Subject:       leaf.Subject.String(),
		Issuer:        leaf.Issuer.String(),
		DNSNames:      append([]string(nil), leaf.DNSNames...),
		NotBefore:     leaf.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:      leaf.NotAfter.UTC().Format(time.RFC3339),
		SHA256:        hex.EncodeToString(sum[:]),
		SelfSigned:    bytes.Equal(leaf.RawSubject, leaf.RawIssuer),
		Expired:       now.After(leaf.NotAfter),
		HostnameValid: leaf.VerifyHostname(host) == nil,
		LeafKeyType:   keyType,
		LeafKeyBits:   keyBits,
		LeafSignature: leaf.SignatureAlgorithm.String(),
	}
	info.DaysUntilExpiry = int(leaf.NotAfter.Sub(now).Hours() / 24)
	analyzePresentedChain(info, state.PeerCertificates, host, now)
	return info
}

func analyzePresentedChain(info *inventory.TLSInfo, presented []*x509.Certificate, host string, now time.Time) {
	n := len(presented)
	if n > maxPresentedChainCerts {
		n = maxPresentedChainCerts
	}
	certs := presented[:n]

	issues := map[string]bool{}
	if info.Expired {
		issues[inventory.TLSIssueExpired] = true
	} else if now.Before(certs[0].NotBefore) {
		issues[inventory.TLSIssueNotYetValid] = true
	}
	if !info.Expired && info.DaysUntilExpiry <= 30 {
		issues[inventory.TLSIssueExpiringSoon] = true
	}
	if !info.HostnameValid {
		issues[inventory.TLSIssueHostnameMismatch] = true
	}
	if info.SelfSigned {
		issues[inventory.TLSIssueSelfSigned] = true
	}
	if inventory.WeakPublicKey(info.LeafKeyType, info.LeafKeyBits) {
		issues[inventory.TLSIssueWeakKey] = true
	}
	if inventory.WeakSignatureAlgorithm(certs[0].SignatureAlgorithm) {
		issues[inventory.TLSIssueWeakSignature] = true
	}

	chain := make([]inventory.TLSCertInfo, 0, n)
	orderBad := false
	sigInvalid := false
	gap := false
	nonLeafExpired := false
	nonLeafNotYetValid := false
	nonLeafWeakKey := false
	nonLeafWeakSig := false
	nonLeafNonCA := false
	allInWindow := true
	for i, c := range certs {
		cSum := sha256.Sum256(c.Raw)
		kt, kb := inventory.PublicKeyTypeAndBits(c.PublicKey)
		ci := inventory.TLSCertInfo{
			Index:           i,
			Subject:         c.Subject.String(),
			Issuer:          c.Issuer.String(),
			DNSNames:        append([]string(nil), c.DNSNames...),
			NotBefore:       c.NotBefore.UTC().Format(time.RFC3339),
			NotAfter:        c.NotAfter.UTC().Format(time.RFC3339),
			KeyType:         kt,
			KeyBits:         kb,
			SignatureAlgo:   c.SignatureAlgorithm.String(),
			SHA256:          hex.EncodeToString(cSum[:]),
			IsCA:            c.IsCA,
			SelfSigned:      bytes.Equal(c.RawSubject, c.RawIssuer),
			Expired:         now.After(c.NotAfter),
			NotYetValid:     now.Before(c.NotBefore),
			KeyWeak:         inventory.WeakPublicKey(kt, kb),
			SignatureWeak:   inventory.WeakSignatureAlgorithm(c.SignatureAlgorithm),
			DaysUntilExpiry: int(c.NotAfter.Sub(now).Hours() / 24),
		}
		for _, ip := range c.IPAddresses {
			ci.IPAddresses = append(ci.IPAddresses, ip.String())
		}
		if ci.Expired || ci.NotYetValid {
			allInWindow = false
		}
		if i > 0 {
			if ci.Expired {
				nonLeafExpired = true
			}
			if ci.NotYetValid {
				nonLeafNotYetValid = true
			}
			if ci.KeyWeak {
				nonLeafWeakKey = true
			}
			if ci.SignatureWeak {
				nonLeafWeakSig = true
			}
			if !ci.IsCA {
				nonLeafNonCA = true
			}
		}
		if i+1 < n {
			next := certs[i+1]
			// SignedByNext: the next presented certificate's subject is this
			// certificate's issuer and its key verifies this certificate.
			issuerIsNext := bytes.Equal(c.RawIssuer, next.RawSubject)
			signedByNext := issuerIsNext && next.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
			// IssuerOfNext: this certificate's subject is the next certificate's
			// issuer and this certificate's key verifies the next certificate.
			issuerOfNext := bytes.Equal(c.RawSubject, next.RawIssuer) &&
				c.CheckSignature(next.SignatureAlgorithm, next.RawTBSCertificate, next.Signature) == nil
			ci.IssuerOfNext = issuerOfNext
			ci.SignedByNext = &signedByNext
			switch {
			case issuerIsNext && !signedByNext:
				ci.OrderIssue = "issuer presented next but signature invalid"
				sigInvalid = true
			case issuerIsNext && signedByNext:
				// proper link
			default:
				// The next presented certificate is not this certificate's issuer.
				// If the real issuer appears later in the presented chain, the
				// chain is out of order; otherwise an intermediate is missing
				// (or the root was simply not sent, which is normal for public CAs
				// and is resolved by system-root verification below).
				foundLater := false
				for j := i + 2; j < n; j++ {
					if bytes.Equal(c.RawIssuer, certs[j].RawSubject) {
						ci.OrderIssue = fmt.Sprintf("issuer is presented at index %d, not index %d", j, i+1)
						foundLater = true
						orderBad = true
						break
					}
				}
				if !foundLater {
					gap = true
				}
			}
		}
		chain = append(chain, ci)
	}

	last := certs[n-1]
	lastSelfSigned := bytes.Equal(last.RawSubject, last.RawIssuer) &&
		last.CheckSignature(last.SignatureAlgorithm, last.RawTBSCertificate, last.Signature) == nil
	if n == 1 && !info.SelfSigned {
		// A lone non-self-signed leaf: its issuer was not presented.
		gap = true
	}

	// Does the chain verify against the host's system trust store? The root is
	// normally not sent by TLS servers, so this is the usual public-CA case.
	// DNSName is left empty on purpose: hostname matching is reported separately
	// via hostname_valid and must not make an otherwise complete chain invalid.
	trustedBySystem := false
	if inter := x509.NewCertPool(); n > 1 {
		for _, c := range certs[1:] {
			inter.AddCert(c)
		}
		if _, err := certs[0].Verify(x509.VerifyOptions{Intermediates: inter, CurrentTime: now}); err == nil {
			trustedBySystem = true
		}
	}

	presentedComplete := lastSelfSigned && !sigInvalid && !orderBad && !gap && allInWindow && !nonLeafNonCA
	chainValid := trustedBySystem || presentedComplete
	if orderBad {
		issues[inventory.TLSIssueChainOrder] = true
	}
	// An untrusted chain whose presented certificates link cleanly but do not
	// end in a self-signed root is simply incomplete: the root (or an
	// intermediate) was not sent. This is the normal public-CA case when the
	// chain verifies against system roots; otherwise it is reported.
	incomplete := !trustedBySystem && !lastSelfSigned && !info.SelfSigned && !sigInvalid && !nonLeafNonCA && !nonLeafExpired && !nonLeafNotYetValid
	if !chainValid && !orderBad {
		if gap || incomplete {
			// The presented certificates do not connect to each other or do not
			// reach a root, and the chain does not verify against system roots:
			// an intermediate (or the root) was not presented.
			issues[inventory.TLSIssueMissingIntermediate] = true
		} else {
			// e.g. invalid signature, non-CA intermediate, expired/not-yet-valid intermediate
			issues["chain_invalid"] = true
		}
	}
	if nonLeafWeakKey {
		issues[inventory.TLSIssueWeakKey] = true
	}
	if nonLeafWeakSig {
		issues[inventory.TLSIssueWeakSignature] = true
	}
	if nonLeafExpired {
		issues["chain_expired"] = true
	}
	if nonLeafNotYetValid {
		issues["chain_not_yet_valid"] = true
	}

	orderOK := !orderBad
	info.Chain = chain
	info.ChainValid = &chainValid
	info.ChainOrderOK = &orderOK
	if trustedBySystem {
		info.ChainVerifiedBy = "system_roots"
	} else {
		info.ChainVerifiedBy = "not_trusted"
	}
	var list []string
	for k := range issues {
		list = append(list, k)
	}
	info.Issues = inventory.SortTLSIssues(list)
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// chainIssueEvidence summarizes chain problems for findings.
func chainIssueEvidence(info *inventory.TLSInfo) string {
	var parts []string
	if info.ChainValid != nil && !*info.ChainValid {
		parts = append(parts, "chain_valid=false")
	}
	if info.ChainOrderOK != nil && !*info.ChainOrderOK {
		parts = append(parts, "chain_order_ok=false")
	}
	if len(info.Issues) > 0 {
		parts = append(parts, "issues: "+strings.Join(info.Issues, ", "))
	}
	return strings.Join(parts, "; ")
}
