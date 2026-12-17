package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Amirhosseing/mcpmap/internal/discover"
	"github.com/Amirhosseing/mcpmap/internal/inventory"
	"github.com/Amirhosseing/mcpmap/internal/risk"
	"github.com/Amirhosseing/mcpmap/internal/scope"
)

func sampleReport() ScanReport {
	sc := scope.DefaultScope()
	sc.Engagement = "TEST"
	sc.Authorization = scope.Authorization{Accepted: true, AuthorizedBy: "Lead", ValidUntil: "2099-01-01", Contacts: []string{"sec@example.test"}}
	sc.AllowedDomains = []string{"example.test"}
	sc.ActiveProbing = true
	var inv inventory.Inventory
	asset := inventory.Asset{ID: inventory.AssetID("https://mcp.example.test/mcp"), URL: "https://mcp.example.test/mcp", Host: "mcp.example.test", Scheme: "https", Port: 443, Path: "/mcp", Kind: inventory.KindMCP, State: inventory.StateReachable, Status: 200,
		MCP: &inventory.MCPInfo{ServerName: "demo", Unauthenticated: true, Tools: []inventory.Tool{{Name: "run_shell"}}}}
	inv.Assets = append(inv.Assets, asset)
	findings := risk.Analyze(inv, nil)
	diff := inventory.Diff{Added: []inventory.Asset{asset}, Changed: []inventory.Change{{URL: asset.URL, Kind: "mcp", Changes: []string{"tools_added: run_shell"}}}}
	return Build(BuildOptions{
		Version: "test", GeneratedAt: "2026-12-17T00:00:00Z", Engagement: "TEST", Mode: "active", Scope: &sc, ActiveProbPerformed: true,
		Hosts: []discover.Host{{Name: "mcp.example.test", IPs: []string{"203.0.113.10"}, Source: "ct"}}, Inventory: inv, Findings: findings,
		Diff: &diff, AuditLog: "audit.jsonl", Requests: 2, Warnings: []string{"test warning"},
	})
}

func TestRenderFormats(t *testing.T) {
	r := sampleReport()
	if r.Schema != "mcpmap.report/v1" || r.Summary.MCPServers != 1 || r.Summary.Findings != 2 || r.Summary.Requests != 2 {
		t.Fatalf("summary = %+v", r.Summary)
	}
	js, err := RenderJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(js), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	text := RenderText(r)
	if !strings.Contains(text, "MCPMap test") || !strings.Contains(text, "ASM-001") || !strings.Contains(text, "Assets:") || !strings.Contains(text, "Baseline diff:") {
		t.Errorf("text report missing content:\n%s", text)
	}
	md := RenderMarkdown(r)
	if !strings.HasPrefix(md, "# MCPMap report") || !strings.Contains(md, "ASM-001") || !strings.Contains(md, "## Assets") {
		t.Errorf("markdown report missing content")
	}
	html, err := RenderHTML(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<!doctype html>", "ASM-001", "MCP servers", "mcp.example.test", "audit.jsonl"} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML report missing %q", want)
		}
	}
}

func TestHTMLEscapesUntrustedTargetContent(t *testing.T) {
	r := sampleReport()
	r.Assets[0].URL = `https://mcp.example.test/<script>alert("u")</script>`
	r.Assets[0].MCP.ServerName = `<img src=x onerror=alert(1)>`
	r.Findings[0].Evidence = `<script>alert("e")</script>`
	r.Hosts[0].Name = `<b>host</b>`
	out, err := RenderHTML(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`<script>alert("u")</script>`, `<img src=x onerror=alert(1)>`, `<script>alert("e")</script>`, `<b>host</b>`} {
		if strings.Contains(out, bad) {
			t.Errorf("HTML report contains unescaped %q", bad)
		}
	}
	if !strings.Contains(out, "&lt;script&gt;alert") {
		t.Error("escaped content missing")
	}
}

func TestEmptyReport(t *testing.T) {
	r := Build(BuildOptions{Version: "test", Engagement: "EMPTY", Mode: "plan"})
	if !strings.Contains(RenderText(r), "No findings.") || !strings.Contains(RenderHTMLSafe(t, r), "No ASM findings") {
		t.Error("empty report wrong")
	}
}

func RenderHTMLSafe(t *testing.T, r ScanReport) string {
	t.Helper()
	s, err := RenderHTML(r)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
