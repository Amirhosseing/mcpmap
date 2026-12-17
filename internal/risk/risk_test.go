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

func TestRulesAndHelpers(t *testing.T) {
	if len(Rules()) != 8 {
		t.Fatalf("rules = %d, want 8", len(Rules()))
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
