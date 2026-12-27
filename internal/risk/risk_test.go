package risk

import (
	"strings"
	"testing"
	"time"

	"github.com/Amirhosseing/mcpmap/internal/inventory"
)

func boolPtr(v bool) *bool { return &v }

func asset(url, host, scheme, kind string) inventory.Asset {
	return inventory.Asset{ID: inventory.AssetID(url), URL: url, Host: host, Scheme: scheme, Port: 443, Path: "/mcp", Kind: kind, State: inventory.StateReachable, Status: 200}
}

func countRule(fs []Finding, id string) int {
	n := 0
	for _, f := range fs {
		if f.RuleID == id {
			n++
		}
	}
	return n
}

func TestMCPAuthAndTools(t *testing.T) {
	unauth := asset("https://mcp.example.test/mcp", "mcp.example.test", "https", inventory.KindMCP)
	unauth.MCP = &inventory.MCPInfo{ServerName: "x", Unauthenticated: true, Tools: []inventory.Tool{
		{Name: "search_docs", ReadOnlyHint: boolPtr(true)}, {Name: "run_shell", DestructiveHint: boolPtr(true)},
	}}
	fs := Analyze(inventory.Inventory{Assets: []inventory.Asset{unauth}}, nil)
	if countRule(fs, "ASM-001") != 1 || countRule(fs, "ASM-002") != 1 {
		t.Fatalf("unauth findings = %+v", fs)
	}
	for _, f := range fs {
		if f.RuleID == "ASM-001" && f.Severity != "critical" {
			t.Errorf("ASM-001 with high-impact tool severity = %s, want critical", f.Severity)
		}
		if f.RuleID == "ASM-002" && (!strings.Contains(f.Evidence, "run_shell") || strings.Contains(f.Evidence, "search_docs")) {
			t.Errorf("ASM-002 evidence = %q", f.Evidence)
		}
	}
	safe := asset("https://safe.example.test/mcp", "safe.example.test", "https", inventory.KindMCP)
	safe.MCP = &inventory.MCPInfo{ServerName: "safe", Unauthenticated: true, Tools: []inventory.Tool{{Name: "search_docs", ReadOnlyHint: boolPtr(true)}}}
	fs2 := Analyze(inventory.Inventory{Assets: []inventory.Asset{safe}}, nil)
	if countRule(fs2, "ASM-001") != 1 || fs2[0].Severity != "high" || countRule(fs2, "ASM-002") != 0 {
		t.Errorf("safe unauth findings = %+v", fs2)
	}
	auth := asset("https://auth.example.test/mcp", "auth.example.test", "https", inventory.KindMCP)
	auth.MCP = &inventory.MCPInfo{AuthRequired: true, Tools: []inventory.Tool{{Name: "search_docs"}}}
	if fs3 := Analyze(inventory.Inventory{Assets: []inventory.Asset{auth}}, nil); len(fs3) != 0 {
		t.Errorf("authenticated safe MCP should have no findings: %+v", fs3)
	}
}

func TestA2AAndPlaintext(t *testing.T) {
	open := asset("http://agent.example.test/.well-known/agent-card.json", "agent.example.test", "http", inventory.KindA2A)
	open.A2A = &inventory.A2AInfo{Name: "agent", Skills: []string{"triage"}}
	fs := Analyze(inventory.Inventory{Assets: []inventory.Asset{open}}, nil)
	if countRule(fs, "ASM-004") != 1 || countRule(fs, "ASM-003") != 1 {
		t.Fatalf("open A2A findings = %+v", fs)
	}
	secured := asset("http://127.0.0.1:8080/mcp", "127.0.0.1", "http", inventory.KindMCP)
	secured.MCP = &inventory.MCPInfo{AuthRequired: true}
	if fs2 := Analyze(inventory.Inventory{Assets: []inventory.Asset{secured}}, nil); len(fs2) != 0 {
		t.Errorf("loopback authenticated MCP should have no findings: %+v", fs2)
	}
	secured.A2A = &inventory.A2AInfo{Name: "secured", Skills: []string{"x"}, SecuritySchemes: []string{"bearerAuth"}}
	secured.Kind = inventory.KindA2A
	secured.URL = "https://agent.example.test/.well-known/agent-card.json"
	secured.Scheme = "https"
	secured.Host = "agent.example.test"
	if fs3 := Analyze(inventory.Inventory{Assets: []inventory.Asset{secured}}, nil); countRule(fs3, "ASM-004") != 0 {
		t.Errorf("secured A2A should not fire ASM-004: %+v", fs3)
	}
}

func TestTLSOAuthRules(t *testing.T) {
	now := time.Now().UTC()
	expired := asset("https://expired.example.test/mcp", "expired.example.test", "https", inventory.KindMCP)
	expired.TLS = &inventory.TLSInfo{Expired: true, NotAfter: "2020-01-01T00:00:00Z", Issuer: "CN=old", SHA256: "aaaa", HostnameValid: true}
	expiring := asset("https://expiring.example.test/mcp", "expiring.example.test", "https", inventory.KindMCP)
	expiring.TLS = &inventory.TLSInfo{DaysUntilExpiry: 5, NotAfter: now.Add(5 * 24 * time.Hour).Format(time.RFC3339), Issuer: "CN=new", SHA256: "bbbb", HostnameValid: true}
	self := asset("https://self.example.test/mcp", "self.example.test", "https", inventory.KindMCP)
	self.TLS = &inventory.TLSInfo{SelfSigned: true, DaysUntilExpiry: 200, NotAfter: now.Add(200 * 24 * time.Hour).Format(time.RFC3339), Issuer: "CN=self", SHA256: "cccc", HostnameValid: true}
	fs := Analyze(inventory.Inventory{Assets: []inventory.Asset{expired, expiring, self}}, nil)
	sevByURL := map[string]string{}
	for _, f := range fs {
		if f.RuleID == "ASM-005" {
			sevByURL[f.URL] = f.Severity
		}
	}
	if sevByURL[expired.URL] != "high" || sevByURL[expiring.URL] != "medium" || sevByURL[self.URL] != "low" {
		t.Errorf("ASM-005 severities = %v", sevByURL)
	}
	oauth := asset("https://auth.example.test/.well-known/oauth-authorization-server", "auth.example.test", "https", inventory.KindOAuth)
	oauth.OAuth = &inventory.OAuthInfo{Issuer: "https://auth.example.test", RegistrationEndpoint: "https://auth.example.test/register"}
	fs2 := Analyze(inventory.Inventory{Assets: []inventory.Asset{oauth}}, nil)
	if countRule(fs2, "ASM-006") != 1 || fs2[0].Severity != "low" {
		t.Errorf("OAuth registration findings = %+v", fs2)
	}
	oauth.OAuth.RegistrationEndpoint = ""
	if fs3 := Analyze(inventory.Inventory{Assets: []inventory.Asset{oauth}}, nil); len(fs3) != 0 {
		t.Errorf("OAuth without registration should have no findings: %+v", fs3)
	}
}

func TestBaselineDiffRules(t *testing.T) {
	existing := asset("https://mcp.example.test/mcp", "mcp.example.test", "https", inventory.KindMCP)
	existing.MCP = &inventory.MCPInfo{AuthRequired: true, ServerName: "mcp", Tools: []inventory.Tool{{Name: "search_docs"}}}
	oldInv := inventory.Inventory{Assets: []inventory.Asset{existing}}
	newInv := inventory.Inventory{Assets: []inventory.Asset{existing}}
	newInv.Assets[0].MCP = &inventory.MCPInfo{AuthRequired: true, ServerName: "mcp", Tools: []inventory.Tool{{Name: "search_docs"}, {Name: "run_shell"}}}
	added := asset("https://new.example.test/mcp", "new.example.test", "https", inventory.KindMCP)
	added.MCP = &inventory.MCPInfo{AuthRequired: true}
	newInv.Assets = append(newInv.Assets, added)
	fs := Analyze(newInv, &oldInv)
	if countRule(fs, "ASM-007") != 1 || countRule(fs, "ASM-008") != 1 {
		t.Fatalf("diff findings = %+v", fs)
	}
	for _, f := range fs {
		if f.RuleID == "ASM-008" && (!strings.Contains(f.Evidence, "tools_added: run_shell") || f.Severity != "high") {
			t.Errorf("ASM-008 = %+v", f)
		}
	}
	// Without baseline no ASM-007/008.
	if fs2 := Analyze(newInv, nil); countRule(fs2, "ASM-007")+countRule(fs2, "ASM-008") != 0 {
		t.Errorf("diff rules fired without baseline: %+v", fs2)
	}
	// Plan/passive candidates are not reachable assets and must not fire ASM-007.
	cand := added
	cand.ID = inventory.AssetID(cand.URL)
	cand.State = inventory.StateCandidate
	if fs3 := Analyze(inventory.Inventory{Assets: []inventory.Asset{cand}}, &inventory.Inventory{}); countRule(fs3, "ASM-007") != 0 {
		t.Errorf("candidate asset fired ASM-007: %+v", fs3)
	}
}

func TestWeakTLSKeyAndSignatureRule(t *testing.T) {
	now := time.Now().UTC()
	future := now.Add(200 * 24 * time.Hour).Format(time.RFC3339)
	past := now.Add(-48 * time.Hour).Format(time.RFC3339)

	rsa1024 := asset("https://rsa1024.example.test/mcp", "rsa1024.example.test", "https", inventory.KindMCP)
	rsa1024.TLS = &inventory.TLSInfo{
		NotBefore: past, NotAfter: future, Issuer: "CN=Good CA", SHA256: strings.Repeat("ab", 32), HostnameValid: true, DaysUntilExpiry: 200,
		LeafKeyType: "RSA", LeafKeyBits: 1024, LeafSignature: "SHA256-RSA",
	}
	sha1 := asset("https://sha1.example.test/mcp", "sha1.example.test", "https", inventory.KindMCP)
	sha1.TLS = &inventory.TLSInfo{
		NotBefore: past, NotAfter: future, Issuer: "CN=Good CA", SHA256: strings.Repeat("cd", 32), HostnameValid: true, DaysUntilExpiry: 200,
		LeafKeyType: "ECDSA", LeafKeyBits: 256, LeafSignature: "SHA1-RSA",
	}
	ec224 := asset("https://ec224.example.test/mcp", "ec224.example.test", "https", inventory.KindMCP)
	ec224.TLS = &inventory.TLSInfo{
		NotBefore: past, NotAfter: future, Issuer: "CN=Good CA", SHA256: strings.Repeat("ef", 32), HostnameValid: true, DaysUntilExpiry: 200,
		LeafKeyType: "ECDSA", LeafKeyBits: 224, LeafSignature: "ECDSA-SHA256",
	}
	weakIntermediate := asset("https://weak-intermediate.example.test/mcp", "weak-intermediate.example.test", "https", inventory.KindMCP)
	weakIntermediate.TLS = &inventory.TLSInfo{
		NotBefore: past, NotAfter: future, Issuer: "CN=Weak CA", SHA256: strings.Repeat("12", 32), HostnameValid: true, DaysUntilExpiry: 200,
		LeafKeyType: "ECDSA", LeafKeyBits: 256, LeafSignature: "ECDSA-SHA256",
		Chain: []inventory.TLSCertInfo{
			{Index: 0, Subject: "CN=weak-intermediate.example.test", Issuer: "CN=Weak SHA1 Intermediate", KeyType: "ECDSA", KeyBits: 256, SignatureAlgo: "ECDSA-SHA256", NotBefore: past, NotAfter: future, DaysUntilExpiry: 200},
			{Index: 1, Subject: "CN=Weak SHA1 Intermediate", Issuer: "CN=Root", KeyType: "RSA", KeyBits: 1024, SignatureAlgo: "SHA1-RSA", KeyWeak: true, SignatureWeak: true, NotBefore: past, NotAfter: future, DaysUntilExpiry: 200},
		},
	}
	strong := asset("https://strong.example.test/mcp", "strong.example.test", "https", inventory.KindMCP)
	strong.TLS = &inventory.TLSInfo{
		NotBefore: past, NotAfter: future, Issuer: "CN=Good CA", SHA256: strings.Repeat("34", 32), HostnameValid: true, DaysUntilExpiry: 200,
		LeafKeyType: "RSA", LeafKeyBits: 2048, LeafSignature: "SHA256-RSA",
	}
	ed := asset("https://ed25519.example.test/mcp", "ed25519.example.test", "https", inventory.KindMCP)
	ed.TLS = &inventory.TLSInfo{
		NotBefore: past, NotAfter: future, Issuer: "CN=Good CA", SHA256: strings.Repeat("56", 32), HostnameValid: true, DaysUntilExpiry: 200,
		LeafKeyType: "Ed25519", LeafKeyBits: 256, LeafSignature: "PureEd25519",
	}
	all := []inventory.Asset{rsa1024, sha1, ec224, weakIntermediate, strong, ed}
	fs := Analyze(inventory.Inventory{Assets: all}, nil)
	got := map[string]string{}
	for _, f := range fs {
		if f.RuleID == "ASM-009" {
			got[f.URL] = f.Severity + "|" + f.Evidence
		}
		if f.RuleID == "ASM-010" || f.RuleID == "ASM-005" {
			t.Errorf("unexpected %s for %s: %+v", f.RuleID, f.URL, f)
		}
	}
	if len(got) != 4 {
		t.Fatalf("ASM-009 fired for %d assets, want 4 (rsa1024, sha1, ec224, weakIntermediate): %v", len(got), got)
	}
	if _, ok := got[strong.URL]; ok {
		t.Error("ASM-009 fired for strong RSA-2048/SHA256 certificate")
	}
	if _, ok := got[ed.URL]; ok {
		t.Error("ASM-009 fired for Ed25519 certificate")
	}
	if !strings.Contains(got[rsa1024.URL], "1024") || !strings.Contains(got[rsa1024.URL], "RSA") {
		t.Errorf("rsa1024 evidence = %q", got[rsa1024.URL])
	}
	if !strings.Contains(got[sha1.URL], "SHA1-RSA") {
		t.Errorf("sha1 evidence = %q", got[sha1.URL])
	}
	if !strings.Contains(got[ec224.URL], "224") {
		t.Errorf("ec224 evidence = %q", got[ec224.URL])
	}
	if !strings.Contains(got[weakIntermediate.URL], "chain[1]") || !strings.Contains(got[weakIntermediate.URL], "SHA1-RSA") {
		t.Errorf("weak intermediate evidence = %q", got[weakIntermediate.URL])
	}
	for _, ev := range got {
		if !strings.HasPrefix(ev, "medium|") {
			t.Errorf("ASM-009 severity = %q, want medium", ev)
		}
	}
}

func TestExpiringMismatchAndChainRule(t *testing.T) {
	now := time.Now().UTC()
	past := now.Add(-48 * time.Hour).Format(time.RFC3339)
	future := now.Add(200 * 24 * time.Hour).Format(time.RFC3339)

	base := func(url string) inventory.Asset {
		return asset(url, strings.TrimPrefix(url, "https://"), "https", inventory.KindMCP)
	}
	healthy := base("https://healthy.example.test/mcp")
	healthy.Host = "healthy.example.test"
	healthy.TLS = &inventory.TLSInfo{NotBefore: past, NotAfter: future, Issuer: "CN=Good CA", SHA256: strings.Repeat("aa", 32), HostnameValid: true, DaysUntilExpiry: 200}

	expiring := base("https://expiring.example.test/mcp")
	expiring.Host = "expiring.example.test"
	expiring.TLS = &inventory.TLSInfo{NotBefore: past, NotAfter: now.Add(10 * 24 * time.Hour).Format(time.RFC3339), Issuer: "CN=Good CA", SHA256: strings.Repeat("bb", 32), HostnameValid: true, DaysUntilExpiry: 10}

	mismatch := base("https://mismatch.example.test/mcp")
	mismatch.Host = "mismatch.example.test"
	mismatch.TLS = &inventory.TLSInfo{NotBefore: past, NotAfter: future, Issuer: "CN=Good CA", SHA256: strings.Repeat("cc", 32), HostnameValid: false, DaysUntilExpiry: 200}

	notYet := base("https://notyet.example.test/mcp")
	notYet.Host = "notyet.example.test"
	notYet.TLS = &inventory.TLSInfo{NotBefore: now.Add(24 * time.Hour).Format(time.RFC3339), NotAfter: future, Issuer: "CN=Good CA", SHA256: strings.Repeat("dd", 32), HostnameValid: true, DaysUntilExpiry: 200, Issues: []string{inventory.TLSIssueNotYetValid}}

	missingIntermediate := base("https://missing-intermediate.example.test/mcp")
	missingIntermediate.Host = "missing-intermediate.example.test"
	missingIntermediate.TLS = &inventory.TLSInfo{NotBefore: past, NotAfter: future, Issuer: "CN=Unsent Intermediate", SHA256: strings.Repeat("ee", 32), HostnameValid: true, DaysUntilExpiry: 200, Issues: []string{inventory.TLSIssueMissingIntermediate}}

	chainExpiring := base("https://chain-expiring.example.test/mcp")
	chainExpiring.Host = "chain-expiring.example.test"
	chainExpiring.TLS = &inventory.TLSInfo{
		NotBefore: past, NotAfter: future, Issuer: "CN=Shorter Intermediate", SHA256: strings.Repeat("f0", 32), HostnameValid: true, DaysUntilExpiry: 200,
		Chain: []inventory.TLSCertInfo{
			{Index: 0, Subject: "CN=chain-expiring.example.test", Issuer: "CN=Shorter Intermediate", NotBefore: past, NotAfter: future, DaysUntilExpiry: 200},
			{Index: 1, Subject: "CN=Shorter Intermediate", Issuer: "CN=Root", NotBefore: past, NotAfter: now.Add(5 * 24 * time.Hour).Format(time.RFC3339), DaysUntilExpiry: 5},
		},
	}
	// Expired leaf: ASM-005 high only, not ASM-010.
	expired := base("https://expired.example.test/mcp")
	expired.Host = "expired.example.test"
	expired.TLS = &inventory.TLSInfo{Expired: true, NotBefore: past, NotAfter: now.Add(-24 * time.Hour).Format(time.RFC3339), Issuer: "CN=Good CA", SHA256: strings.Repeat("99", 32), HostnameValid: true, DaysUntilExpiry: -1}

	all := []inventory.Asset{healthy, expiring, mismatch, notYet, missingIntermediate, chainExpiring, expired}
	fs := Analyze(inventory.Inventory{Assets: all}, nil)
	byURL := map[string]map[string]string{}
	for _, f := range fs {
		if byURL[f.URL] == nil {
			byURL[f.URL] = map[string]string{}
		}
		byURL[f.URL][f.RuleID] = f.Severity + "|" + f.Evidence
	}
	if _, ok := byURL[healthy.URL]; ok {
		t.Errorf("healthy certificate produced findings: %v", byURL[healthy.URL])
	}
	for _, a := range []inventory.Asset{expiring, mismatch, notYet, chainExpiring} {
		ev, ok := byURL[a.URL]["ASM-010"]
		if !ok {
			t.Errorf("ASM-010 missing for %s: %v", a.URL, byURL[a.URL])
			continue
		}
		if !strings.HasPrefix(ev, "medium|") {
			t.Errorf("ASM-010 severity for %s = %q, want medium", a.URL, ev)
		}
	}
	if ev := byURL[missingIntermediate.URL]["ASM-010"]; !strings.HasPrefix(ev, "high|") || !strings.Contains(ev, "missing an intermediate") {
		t.Errorf("missing-intermediate ASM-010 = %q, want high with evidence", ev)
	}
	if ev := byURL[chainExpiring.URL]["ASM-010"]; !strings.Contains(ev, "chain[1]") || !strings.Contains(ev, "expires within 30 days") {
		t.Errorf("chain-expiring ASM-010 = %q", ev)
	}
	if ev := byURL[mismatch.URL]["ASM-010"]; !strings.Contains(ev, "does not match hostname mismatch.example.test") {
		t.Errorf("mismatch ASM-010 = %q", ev)
	}
	if _, ok := byURL[expired.URL]["ASM-010"]; ok {
		t.Errorf("expired leaf should not produce ASM-010: %v", byURL[expired.URL])
	}
	if ev := byURL[expired.URL]["ASM-005"]; !strings.HasPrefix(ev, "high|") {
		t.Errorf("expired ASM-005 = %q, want high", ev)
	}
}

func TestRulesAndHelpers(t *testing.T) {
	if len(Rules()) != 10 {
		t.Fatalf("rules = %d, want 10", len(Rules()))
	}
	if !MeetsThreshold("critical", "high") || MeetsThreshold("low", "medium") || MeetsThreshold("critical", "none") {
		t.Error("MeetsThreshold logic wrong")
	}
	mcp := &inventory.MCPInfo{Tools: []inventory.Tool{{Name: "read_doc"}, {Name: "delete_file"}, {Name: "custom", DestructiveHint: boolPtr(true)}, {Name: "benign"}}}
	got := HighImpactTools(mcp)
	want := []string{"custom", "delete_file"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("HighImpactTools = %v, want %v", got, want)
	}
}
