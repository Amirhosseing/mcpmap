package discover

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Amirhosseing/mcpmap/internal/scope"
)

func testDiscoverScope(t *testing.T, extra string) *scope.Scope {
	t.Helper()
	yaml := `schema: mcpmap.scope/v1
engagement: TEST
authorization:
  accepted: true
  authorized_by: Test Lead
  valid_until: "2099-01-01"
  contacts: [test@example.test]
allowed_domains: [demo.test]
allowed_cidrs: ["203.0.113.0/24"]
active_probing: false
limits:
  requests_per_second: 2
  max_requests_per_host: 6
  max_total_requests: 20
  timeout_seconds: 2
  max_response_bytes: 4096
passive:
  ct: false
  dns: false
  ct_source: fixture
` + extra
	sc, err := scope.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

func TestFixtureDiscoveryAndCandidates(t *testing.T) {
	sc := testDiscoverScope(t, "endpoints:\n  - url: https://explicit.demo.test/mcp\n    kind: mcp\n")
	fixture := `{
  "certificates": [{"domain": "mcp.demo.test"}, {"domain": "*.demo.test"}, {"domain": "evil.test"}],
  "resolved": {"mcp.demo.test": ["203.0.113.10"], "explicit.demo.test": ["203.0.113.11"], "evil.test": ["198.51.100.1"]},
  "hostnames": ["agent.demo.test", "mcp.demo.test"]
}`
	fxPath := filepath.Join(t.TempDir(), "fixture.json")
	if err := os.WriteFile(fxPath, []byte(fixture), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Build(context.Background(), sc, fxPath, time.Now(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hosts) != 2 {
		t.Fatalf("hosts = %+v, want 2", res.Hosts)
	}
	if res.Hosts[0].Name != "explicit.demo.test" || res.Hosts[1].Name != "mcp.demo.test" {
		t.Errorf("hosts not sorted/in scope: %+v", res.Hosts)
	}
	for _, h := range res.Hosts {
		if len(h.IPs) != 1 || strings.HasPrefix(h.IPs[0], "198.51") {
			t.Errorf("host IPs wrong: %+v", h)
		}
	}
	if len(res.Candidates) != 10 {
		t.Fatalf("candidates = %d, want 10: %+v", len(res.Candidates), res.Candidates)
	}
	kinds := map[string]int{}
	for _, c := range res.Candidates {
		kinds[c.Kind]++
		if strings.Contains(c.URL, "evil.test") || strings.Contains(c.URL, "*.demo.test") {
			t.Errorf("out-of-scope/wildcard candidate: %s", c.URL)
		}
	}
	if kinds["mcp"] != 2 || kinds["oauth_metadata"] != 4 || kinds["a2a"] != 4 {
		t.Errorf("candidate kinds = %v", kinds)
	}
	foundWarn := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "agent.demo.test") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Errorf("expected warning for unresolved agent.demo.test: %v", res.Warnings)
	}
	// Explicit endpoint should win for https://explicit.demo.test/mcp.
	for _, c := range res.Candidates {
		if c.URL == "https://explicit.demo.test/mcp" && c.Source != "explicit" {
			t.Errorf("explicit endpoint did not win: %+v", c)
		}
	}
}

func TestExplicitOnlyAndInferKind(t *testing.T) {
	sc := testDiscoverScope(t, "endpoints:\n  - url: https://explicit.demo.test/custom-mcp\n  - url: https://explicit.demo.test/.well-known/agent-card.json\n")
	res, err := Build(context.Background(), sc, "", time.Now(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hosts) != 0 {
		t.Errorf("no seeds/CT/DNS -> no hosts, got %+v", res.Hosts)
	}
	if len(res.Candidates) != 2 {
		t.Fatalf("candidates = %+v", res.Candidates)
	}
	kinds := map[string]string{}
	for _, c := range res.Candidates {
		kinds[c.URL] = c.Kind
	}
	if kinds["https://explicit.demo.test/custom-mcp"] != "mcp" || kinds["https://explicit.demo.test/.well-known/agent-card.json"] != "a2a" {
		t.Errorf("kinds = %v", kinds)
	}
}

func TestInferKindAndHelpers(t *testing.T) {
	cases := []struct{ path, hint, want string }{
		{"/mcp", "", "mcp"},
		{"/v1/sse", "", "mcp"},
		{"/.well-known/agent-card.json", "", "a2a"},
		{"/.well-known/oauth-protected-resource", "", "oauth_metadata"},
		{"/x", "agent", "a2a"},
		{"/x", "mcp", "mcp"},
		{"/x", "", "auto"},
	}
	for _, tc := range cases {
		if got := inferKind(tc.path, tc.hint); got != tc.want {
			t.Errorf("inferKind(%q,%q) = %q, want %q", tc.path, tc.hint, got, tc.want)
		}
	}
	for _, tc := range []struct{ in, want string }{
		{"*.demo.test", ""}, {"MCP.Demo.Test.", "mcp.demo.test"}, {"203.0.113.1", ""}, {"a b.test", ""},
	} {
		if got := normalizeCTName(tc.in); got != tc.want {
			t.Errorf("normalizeCTName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if got := canonicalURL("https", "mcp.demo.test", 443, "/mcp"); got != "https://mcp.demo.test/mcp" {
		t.Errorf("canonicalURL default port = %q", got)
	}
	if got := canonicalURL("http", "mcp.demo.test", 8080, ""); got != "http://mcp.demo.test:8080/" {
		t.Errorf("canonicalURL custom port = %q", got)
	}
}
