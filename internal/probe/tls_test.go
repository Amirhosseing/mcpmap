package probe

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amirhosseing/mcpmap/internal/inventory"
	"github.com/Amirhosseing/mcpmap/internal/scope"
)

// certSpec describes a synthetic certificate to generate for tests.
type certSpec struct {
	cn        string
	dnsNames  []string
	ips       []net.IP
	isCA      bool
	notBefore time.Time
	notAfter  time.Time
	key       crypto.Signer
	sigAlg    x509.SignatureAlgorithm
}

func newRSAKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("rsa %d: %v", bits, err)
	}
	return k
}

func newECDSAKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa: %v", err)
	}
	return k
}

func issueCert(t *testing.T, spec certSpec, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, []byte) {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: spec.cn},
		NotBefore:             spec.notBefore,
		NotAfter:              spec.notAfter,
		DNSNames:              spec.dnsNames,
		IPAddresses:           spec.ips,
		IsCA:                  spec.isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm:    spec.sigAlg,
	}
	if spec.isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	if parent == nil {
		parent = tmpl
		parentKey = spec.key
	}
	// The signature algorithm must match the issuer's key type; callers pass
	// the leaf's desired algorithm, which only applies when the leaf is
	// self-signed (issuer == subject).
	switch parentKey.(type) {
	case *rsa.PrivateKey:
		if spec.sigAlg == x509.ECDSAWithSHA256 || spec.sigAlg == x509.ECDSAWithSHA384 || spec.sigAlg == x509.ECDSAWithSHA512 || spec.sigAlg == x509.ECDSAWithSHA1 {
			spec.sigAlg = x509.SHA256WithRSA
		}
	case *ecdsa.PrivateKey:
		if strings.Contains(spec.sigAlg.String(), "RSA") {
			spec.sigAlg = x509.ECDSAWithSHA256
		}
	}
	tmpl.SignatureAlgorithm = spec.sigAlg
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, spec.key.Public(), parentKey)
	if err != nil {
		t.Fatalf("create cert %s: %v", spec.cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, der
}

func stateWith(certs ...*x509.Certificate) *tls.ConnectionState {
	return &tls.ConnectionState{Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256, PeerCertificates: certs}
}

func hasIssue(info *inventory.TLSInfo, issue string) bool {
	for _, i := range info.Issues {
		if i == issue {
			return true
		}
	}
	return false
}

func TestTLSChainCompleteWithPresentedRoot(t *testing.T) {
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	nb, na := now.Add(-24*time.Hour), now.Add(365*24*time.Hour)
	rootKey := newRSAKey(t, 2048)
	root, _ := issueCert(t, certSpec{cn: "Test Root", isCA: true, notBefore: nb, notAfter: na, key: rootKey, sigAlg: x509.SHA256WithRSA}, nil, nil)
	interKey := newRSAKey(t, 2048)
	inter, _ := issueCert(t, certSpec{cn: "Test Intermediate", isCA: true, notBefore: nb, notAfter: na, key: interKey, sigAlg: x509.SHA256WithRSA}, root, rootKey)
	leafKey := newECDSAKey(t, elliptic.P256())
	leaf, _ := issueCert(t, certSpec{cn: "mcp.example.test", dnsNames: []string{"mcp.example.test"}, notBefore: nb, notAfter: na, key: leafKey, sigAlg: x509.ECDSAWithSHA256}, inter, interKey)

	info := tlsInfo(stateWith(leaf, inter, root), "mcp.example.test", now)
	if info == nil {
		t.Fatal("nil TLS info")
	}
	if len(info.Chain) != 3 {
		t.Fatalf("chain length = %d, want 3", len(info.Chain))
	}
	if info.ChainValid == nil || !*info.ChainValid {
		t.Errorf("chain_valid = %v, want true; issues=%v", info.ChainValid, info.Issues)
	}
	if info.ChainVerifiedBy != "not_trusted" {
		t.Errorf("chain_verified_by = %q, want not_trusted (private test root)", info.ChainVerifiedBy)
	}
	if info.ChainOrderOK == nil || !*info.ChainOrderOK {
		t.Errorf("chain_order_ok = %v, want true", info.ChainOrderOK)
	}
	if info.LeafKeyType != "ECDSA" || info.LeafKeyBits != 256 || info.LeafSignature != "SHA256-RSA" {
		// The leaf's own signature algorithm is determined by the issuer's key
		// (the RSA intermediate above), not by the leaf key type.
		t.Errorf("leaf key/sig = %s/%d/%s", info.LeafKeyType, info.LeafKeyBits, info.LeafSignature)
	}
	// Wire order (leaf, intermediate, root): each cert is signed by the next
	// presented cert, and no cert is the issuer of the next one.
	for i := 0; i < 2; i++ {
		if info.Chain[i].SignedByNext == nil || !*info.Chain[i].SignedByNext {
			t.Errorf("chain[%d] SignedByNext = %v, want true", i, info.Chain[i].SignedByNext)
		}
		if info.Chain[i].IssuerOfNext {
			t.Errorf("chain[%d] IssuerOfNext = true in a correctly ordered chain", i)
		}
	}
	if info.Chain[2].SelfSigned != true || !info.Chain[2].IsCA || info.Chain[2].SignedByNext != nil {
		t.Errorf("root chain entry = %+v", info.Chain[2])
	}
	if !info.Chain[1].IsCA || info.Chain[2].IsCA != true || !info.Chain[2].SelfSigned {
		t.Errorf("chain cert flags = %+v / %+v", info.Chain[1], info.Chain[2])
	}
	if len(info.Chain[0].SHA256) != 64 || info.Chain[0].SHA256 != info.SHA256 {
		t.Errorf("chain[0] sha256 = %q, leaf sha256 = %q", info.Chain[0].SHA256, info.SHA256)
	}
	if len(info.Issues) != 0 {
		t.Errorf("healthy chain issues = %v, want none", info.Issues)
	}
	if !info.HostnameValid || info.SelfSigned || info.Expired || info.DaysUntilExpiry != 365 {
		t.Errorf("leaf summary = %+v", info)
	}
}

func TestTLSChainMissingIntermediate(t *testing.T) {
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	nb, na := now.Add(-24*time.Hour), now.Add(365*24*time.Hour)
	rootKey := newRSAKey(t, 2048)
	root, _ := issueCert(t, certSpec{cn: "Test Root", isCA: true, notBefore: nb, notAfter: na, key: rootKey, sigAlg: x509.SHA256WithRSA}, nil, nil)
	interKey := newRSAKey(t, 2048)
	inter, _ := issueCert(t, certSpec{cn: "Test Intermediate", isCA: true, notBefore: nb, notAfter: na, key: interKey, sigAlg: x509.SHA256WithRSA}, root, rootKey)
	leafKey := newRSAKey(t, 2048)
	leaf, _ := issueCert(t, certSpec{cn: "mcp.example.test", dnsNames: []string{"mcp.example.test"}, notBefore: nb, notAfter: na, key: leafKey, sigAlg: x509.SHA256WithRSA}, inter, interKey)

	// Server sends leaf + root but omits the intermediate.
	info := tlsInfo(stateWith(leaf, root), "mcp.example.test", now)
	if info.ChainValid == nil || *info.ChainValid {
		t.Errorf("chain_valid = %v, want false when intermediate is omitted", info.ChainValid)
	}
	if !hasIssue(info, inventory.TLSIssueMissingIntermediate) {
		t.Errorf("issues = %v, want missing_intermediate", info.Issues)
	}
	if info.Chain[0].OrderIssue != "" {
		t.Errorf("leaf order_issue = %q (root is not claimed as issuer)", info.Chain[0].OrderIssue)
	}
	if info.ChainOrderOK == nil || !*info.ChainOrderOK {
		t.Errorf("chain_order_ok = %v, want true (order is fine, intermediate is absent)", info.ChainOrderOK)
	}

	// Server sends only the leaf (no intermediate, no root).
	onlyLeaf := tlsInfo(stateWith(leaf), "mcp.example.test", now)
	if onlyLeaf.ChainValid == nil || *onlyLeaf.ChainValid {
		t.Errorf("leaf-only chain_valid = %v, want false", onlyLeaf.ChainValid)
	}
	if !hasIssue(onlyLeaf, inventory.TLSIssueMissingIntermediate) {
		t.Errorf("leaf-only issues = %v, want missing_intermediate", onlyLeaf.Issues)
	}
}

func TestTLSChainOutOfOrder(t *testing.T) {
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	nb, na := now.Add(-24*time.Hour), now.Add(365*24*time.Hour)
	rootKey := newRSAKey(t, 2048)
	root, _ := issueCert(t, certSpec{cn: "Test Root", isCA: true, notBefore: nb, notAfter: na, key: rootKey, sigAlg: x509.SHA256WithRSA}, nil, nil)
	interKey := newRSAKey(t, 2048)
	inter, _ := issueCert(t, certSpec{cn: "Test Intermediate", isCA: true, notBefore: nb, notAfter: na, key: interKey, sigAlg: x509.SHA256WithRSA}, root, rootKey)
	leafKey := newRSAKey(t, 2048)
	leaf, _ := issueCert(t, certSpec{cn: "mcp.example.test", dnsNames: []string{"mcp.example.test"}, notBefore: nb, notAfter: na, key: leafKey, sigAlg: x509.SHA256WithRSA}, inter, interKey)

	info := tlsInfo(stateWith(leaf, root, inter), "mcp.example.test", now)
	if info.ChainValid == nil || *info.ChainValid {
		t.Errorf("out-of-order chain_valid = %v, want false", info.ChainValid)
	}
	if info.ChainOrderOK == nil || *info.ChainOrderOK {
		t.Errorf("chain_order_ok = %v, want false", info.ChainOrderOK)
	}
	if !hasIssue(info, inventory.TLSIssueChainOrder) {
		t.Errorf("issues = %v, want chain_order", info.Issues)
	}
	if info.Chain[0].OrderIssue == "" || !strings.Contains(info.Chain[0].OrderIssue, "index 2") {
		t.Errorf("leaf order_issue = %q, want mention of issuer at index 2", info.Chain[0].OrderIssue)
	}
	if !info.Chain[1].IssuerOfNext {
		t.Errorf("chain[1] (root presented before its child intermediate) should have IssuerOfNext=true: %+v", info.Chain[1])
	}
}

func TestTLSWeakKeyAndSignature(t *testing.T) {
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	nb, na := now.Add(-24*time.Hour), now.Add(365*24*time.Hour)
	rootKey := newRSAKey(t, 2048)
	root, _ := issueCert(t, certSpec{cn: "Test Root", isCA: true, notBefore: nb, notAfter: na, key: rootKey, sigAlg: x509.SHA256WithRSA}, nil, nil)
	weakKey := newRSAKey(t, 1024)
	leafWeakKey, _ := issueCert(t, certSpec{cn: "weak.example.test", dnsNames: []string{"weak.example.test"}, notBefore: nb, notAfter: na, key: weakKey, sigAlg: x509.SHA1WithRSA}, root, rootKey)

	info := tlsInfo(stateWith(leafWeakKey), "weak.example.test", now)
	if info.LeafKeyType != "RSA" || info.LeafKeyBits != 1024 {
		t.Errorf("leaf key = %s/%d, want RSA/1024", info.LeafKeyType, info.LeafKeyBits)
	}
	if !strings.Contains(strings.ToUpper(info.LeafSignature), "SHA1") {
		t.Errorf("leaf signature = %q, want SHA1-RSA", info.LeafSignature)
	}
	if !hasIssue(info, inventory.TLSIssueWeakKey) || !hasIssue(info, inventory.TLSIssueWeakSignature) {
		t.Errorf("issues = %v, want weak_key and weak_signature", info.Issues)
	}
	if !info.Chain[0].KeyWeak || !info.Chain[0].SignatureWeak {
		t.Errorf("chain[0] weak flags = %+v", info.Chain[0])
	}

	// Weak ECDSA P-224 leaf.
	p224Key := newECDSAKey(t, elliptic.P224())
	ecLeaf, _ := issueCert(t, certSpec{cn: "p224.example.test", dnsNames: []string{"p224.example.test"}, notBefore: nb, notAfter: na, key: p224Key, sigAlg: x509.ECDSAWithSHA256}, root, rootKey)
	ecInfo := tlsInfo(stateWith(ecLeaf), "p224.example.test", now)
	if ecInfo.LeafKeyType != "ECDSA" || ecInfo.LeafKeyBits != 224 || !hasIssue(ecInfo, inventory.TLSIssueWeakKey) {
		t.Errorf("P-224 leaf = %s/%d issues=%v", ecInfo.LeafKeyType, ecInfo.LeafKeyBits, ecInfo.Issues)
	}
	if hasIssue(ecInfo, inventory.TLSIssueWeakSignature) {
		t.Errorf("P-224 ECDSA-SHA256 leaf should not be flagged weak_signature: %v", ecInfo.Issues)
	}

	// Strong leaf, weak intermediate (SHA-1 + RSA-1024).
	interKey := newRSAKey(t, 1024)
	weakInter, _ := issueCert(t, certSpec{cn: "Weak Intermediate", isCA: true, notBefore: nb, notAfter: na, key: interKey, sigAlg: x509.SHA1WithRSA}, root, rootKey)
	goodKey := newECDSAKey(t, elliptic.P256())
	goodLeaf, _ := issueCert(t, certSpec{cn: "good.example.test", dnsNames: []string{"good.example.test"}, notBefore: nb, notAfter: na, key: goodKey, sigAlg: x509.ECDSAWithSHA256}, weakInter, interKey)
	chainInfo := tlsInfo(stateWith(goodLeaf, weakInter, root), "good.example.test", now)
	if !hasIssue(chainInfo, inventory.TLSIssueWeakKey) || !hasIssue(chainInfo, inventory.TLSIssueWeakSignature) {
		t.Errorf("weak intermediate issues = %v, want weak_key and weak_signature", chainInfo.Issues)
	}
	if !chainInfo.Chain[1].KeyWeak || !chainInfo.Chain[1].SignatureWeak || chainInfo.Chain[0].KeyWeak || chainInfo.Chain[0].SignatureWeak {
		t.Errorf("chain weak flags = %+v / %+v", chainInfo.Chain[0], chainInfo.Chain[1])
	}
}

func TestTLSExpiryValidityAndHostname(t *testing.T) {
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	rootKey := newRSAKey(t, 2048)
	root, _ := issueCert(t, certSpec{cn: "Test Root", isCA: true, notBefore: now.Add(-48 * time.Hour), notAfter: now.Add(3650 * 24 * time.Hour), key: rootKey, sigAlg: x509.SHA256WithRSA}, nil, nil)
	leafKey := newECDSAKey(t, elliptic.P256())

	expired, _ := issueCert(t, certSpec{cn: "expired.example.test", dnsNames: []string{"expired.example.test"}, notBefore: now.Add(-72 * time.Hour), notAfter: now.Add(-24 * time.Hour), key: leafKey, sigAlg: x509.ECDSAWithSHA256}, root, rootKey)
	info := tlsInfo(stateWith(expired), "expired.example.test", now)
	if !info.Expired || !hasIssue(info, inventory.TLSIssueExpired) || hasIssue(info, inventory.TLSIssueExpiringSoon) {
		t.Errorf("expired issues = %v expired=%v", info.Issues, info.Expired)
	}
	if !info.Chain[0].Expired || info.Chain[0].NotYetValid {
		t.Errorf("expired chain[0] = %+v", info.Chain[0])
	}

	expiring, _ := issueCert(t, certSpec{cn: "expiring.example.test", dnsNames: []string{"expiring.example.test"}, notBefore: now.Add(-24 * time.Hour), notAfter: now.Add(10 * 24 * time.Hour), key: leafKey, sigAlg: x509.ECDSAWithSHA256}, root, rootKey)
	info = tlsInfo(stateWith(expiring), "expiring.example.test", now)
	if info.Expired || !hasIssue(info, inventory.TLSIssueExpiringSoon) || info.DaysUntilExpiry != 10 {
		t.Errorf("expiring issues = %v days=%d", info.Issues, info.DaysUntilExpiry)
	}

	notYet, _ := issueCert(t, certSpec{cn: "notyet.example.test", dnsNames: []string{"notyet.example.test"}, notBefore: now.Add(24 * time.Hour), notAfter: now.Add(365 * 24 * time.Hour), key: leafKey, sigAlg: x509.ECDSAWithSHA256}, root, rootKey)
	info = tlsInfo(stateWith(notYet), "notyet.example.test", now)
	if !hasIssue(info, inventory.TLSIssueNotYetValid) || info.Expired || !info.Chain[0].NotYetValid {
		t.Errorf("not-yet-valid issues = %v chain[0]=%+v", info.Issues, info.Chain[0])
	}

	mismatch, _ := issueCert(t, certSpec{cn: "other.example.test", dnsNames: []string{"other.example.test"}, notBefore: now.Add(-24 * time.Hour), notAfter: now.Add(365 * 24 * time.Hour), key: leafKey, sigAlg: x509.ECDSAWithSHA256}, root, rootKey)
	info = tlsInfo(stateWith(mismatch), "mcp.example.test", now)
	if info.HostnameValid || !hasIssue(info, inventory.TLSIssueHostnameMismatch) {
		t.Errorf("mismatch hostname_valid=%v issues=%v", info.HostnameValid, info.Issues)
	}

	// A long-lived leaf but an intermediate expiring in 5 days.
	nb := now.Add(-24 * time.Hour)
	shortInterKey := newRSAKey(t, 2048)
	shortInter, _ := issueCert(t, certSpec{cn: "Short Intermediate", isCA: true, notBefore: nb, notAfter: now.Add(5 * 24 * time.Hour), key: shortInterKey, sigAlg: x509.SHA256WithRSA}, root, rootKey)
	goodLeaf, _ := issueCert(t, certSpec{cn: "chain.example.test", dnsNames: []string{"chain.example.test"}, notBefore: nb, notAfter: now.Add(365 * 24 * time.Hour), key: leafKey, sigAlg: x509.ECDSAWithSHA256}, shortInter, shortInterKey)
	info = tlsInfo(stateWith(goodLeaf, shortInter, root), "chain.example.test", now)
	if info.ChainValid == nil || !*info.ChainValid {
		t.Errorf("chain with still-valid expiring intermediate should validate: %v issues=%v", info.ChainValid, info.Issues)
	}
	if hasIssue(info, inventory.TLSIssueExpiringSoon) {
		t.Errorf("leaf is not expiring soon; issues=%v", info.Issues)
	}
	if info.Chain[1].DaysUntilExpiry != 5 || info.Chain[1].Expired {
		t.Errorf("intermediate days=%d expired=%v", info.Chain[1].DaysUntilExpiry, info.Chain[1].Expired)
	}

	// Expired intermediate makes the presented chain invalid.
	expiredInterKey := newRSAKey(t, 2048)
	expiredInter, _ := issueCert(t, certSpec{cn: "Expired Intermediate", isCA: true, notBefore: now.Add(-72 * time.Hour), notAfter: now.Add(-24 * time.Hour), key: expiredInterKey, sigAlg: x509.SHA256WithRSA}, root, rootKey)
	leafViaExpired, _ := issueCert(t, certSpec{cn: "via-expired.example.test", dnsNames: []string{"via-expired.example.test"}, notBefore: nb, notAfter: now.Add(365 * 24 * time.Hour), key: leafKey, sigAlg: x509.ECDSAWithSHA256}, expiredInter, expiredInterKey)
	info = tlsInfo(stateWith(leafViaExpired, expiredInter, root), "via-expired.example.test", now)
	if info.ChainValid == nil || *info.ChainValid {
		t.Errorf("chain with expired intermediate should be invalid: %v issues=%v", info.ChainValid, info.Issues)
	}
	if !hasIssue(info, "chain_expired") {
		t.Errorf("issues = %v, want chain_expired", info.Issues)
	}
}

func TestTLSSelfSignedAndCap(t *testing.T) {
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	key := newECDSAKey(t, elliptic.P256())
	self, _ := issueCert(t, certSpec{cn: "self.example.test", dnsNames: []string{"self.example.test"}, isCA: true, notBefore: now.Add(-time.Hour), notAfter: now.Add(365 * 24 * time.Hour), key: key, sigAlg: x509.ECDSAWithSHA256}, nil, nil)
	info := tlsInfo(stateWith(self), "self.example.test", now)
	if !info.SelfSigned || !hasIssue(info, inventory.TLSIssueSelfSigned) {
		t.Errorf("self-signed: self=%v issues=%v", info.SelfSigned, info.Issues)
	}
	if info.ChainValid == nil || !*info.ChainValid {
		t.Errorf("single self-signed leaf should be a complete (untrusted) chain: %v issues=%v", info.ChainValid, info.Issues)
	}
	if hasIssue(info, inventory.TLSIssueMissingIntermediate) {
		t.Errorf("self-signed leaf must not report missing_intermediate: %v", info.Issues)
	}
	if len(info.Chain) != 1 || !info.Chain[0].SelfSigned || !info.Chain[0].IsCA {
		t.Errorf("self-signed chain = %+v", info.Chain)
	}

	// A hostile peer presenting more certificates than the cap only gets the
	// first maxPresentedChainCerts parsed and stored.
	many := make([]*x509.Certificate, 0, maxPresentedChainCerts+5)
	many = append(many, self)
	for i := 0; i < maxPresentedChainCerts+4; i++ {
		many = append(many, self)
	}
	capped := tlsInfo(stateWith(many...), "self.example.test", now)
	if len(capped.Chain) != maxPresentedChainCerts {
		t.Errorf("capped chain length = %d, want %d", len(capped.Chain), maxPresentedChainCerts)
	}

	if tlsInfo(nil, "x", now) != nil || tlsInfo(&tls.ConnectionState{}, "x", now) != nil {
		t.Error("nil/empty TLS state should produce nil TLS info")
	}
}

// TestProbeTLSChainOverHandshake exercises the full active path: a local TLS
// server presents leaf + intermediate and the prober records the parsed chain.
func TestProbeTLSChainOverHandshake(t *testing.T) {
	now := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	nb, na := now.Add(-24*time.Hour), now.Add(365*24*time.Hour)
	rootKey := newRSAKey(t, 2048)
	root, _ := issueCert(t, certSpec{cn: "Test Root", isCA: true, notBefore: nb, notAfter: na, key: rootKey, sigAlg: x509.SHA256WithRSA}, nil, nil)
	interKey := newRSAKey(t, 2048)
	inter, interDER := issueCert(t, certSpec{cn: "Test Intermediate", isCA: true, notBefore: nb, notAfter: na, key: interKey, sigAlg: x509.SHA256WithRSA}, root, rootKey)
	leafKey := newECDSAKey(t, elliptic.P256())
	_, leafDER := issueCert(t, certSpec{cn: "localhost", dnsNames: []string{"localhost"}, ips: []net.IP{net.ParseIP("127.0.0.1")}, notBefore: nb, notAfter: na, key: leafKey, sigAlg: x509.ECDSAWithSHA256}, inter, interKey)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="mcp"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, interDER}, PrivateKey: leafKey}}}
	srv.StartTLS()
	defer srv.Close()

	audit, _ := openTestAudit(t, now)
	sc := testScope(t, []scope.Endpoint{{URL: srv.URL + "/mcp", Kind: "mcp"}}, 1000, 10, 10)
	// Clock = certificate validity window so the private test certs are current.
	clock := func() time.Time { return time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC) }
	p := NewProber(sc, audit, clock)
	// Dial the in-scope candidate by a name in the certificate SANs (127.0.0.1):
	// srv.URL may use the IPv6 loopback [::1], which is not in the SAN list.
	cand := candidate(t, srv.URL+"/mcp", inventory.KindMCP)
	cand.URL = "https://127.0.0.1:" + strconv.Itoa(cand.Port) + "/mcp"
	cand.Host = "127.0.0.1"
	a := p.Probe(context.Background(), cand)
	if a.TLS == nil {
		t.Fatalf("TLS info missing: %+v", a)
	}
	info := a.TLS
	if len(info.Chain) != 2 {
		t.Fatalf("presented chain length = %d, want 2 (leaf + intermediate)", len(info.Chain))
	}
	if info.LeafKeyType != "ECDSA" || info.LeafKeyBits != 256 || info.LeafSignature != "SHA256-RSA" {
		t.Errorf("leaf key/sig = %s/%d/%s", info.LeafKeyType, info.LeafKeyBits, info.LeafSignature)
	}
	if info.Chain[1].Subject != "CN=Test Intermediate" || !info.Chain[1].IsCA || info.Chain[1].KeyType != "RSA" || info.Chain[1].KeyBits != 2048 {
		t.Errorf("chain[1] = %+v", info.Chain[1])
	}
	// Root omitted and not in system roots -> chain invalid / incomplete, but
	// the leaf hostname is valid and there are no weak-key issues.
	if info.ChainValid == nil || *info.ChainValid {
		t.Errorf("chain_valid = %v, want false (root omitted, private CA)", info.ChainValid)
	}
	if !hasIssue(info, inventory.TLSIssueMissingIntermediate) {
		t.Errorf("issues = %v, want missing_intermediate", info.Issues)
	}
	if hasIssue(info, inventory.TLSIssueWeakKey) || hasIssue(info, inventory.TLSIssueWeakSignature) || hasIssue(info, inventory.TLSIssueExpired) || hasIssue(info, inventory.TLSIssueExpiringSoon) {
		t.Errorf("unexpected issues: %v", info.Issues)
	}
	if !info.HostnameValid || info.SelfSigned {
		t.Errorf("leaf flags: hostname_valid=%v self_signed=%v", info.HostnameValid, info.SelfSigned)
	}
	// No weak/expiry rules should fire; the missing chain does not trigger
	// ASM-009 (it is reported by ASM-010 from the inventory).
	if len(info.Chain[0].IPAddresses) != 1 || info.Chain[0].IPAddresses[0] != "127.0.0.1" {
		t.Errorf("chain[0] IP SANs = %v", info.Chain[0].IPAddresses)
	}
	// Sanity: the intermediate DER parses as the certificate we stored.
	block, _ := pem.Decode(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: interDER}))
	if block == nil {
		t.Fatal("pem round-trip failed")
	}
}
