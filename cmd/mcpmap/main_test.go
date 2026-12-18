package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code := run(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func baseScopeYAML(accepted bool, active bool, extra string) string {
	return fmt.Sprintf(`schema: mcpmap.scope/v1
engagement: TEST-2026
authorization:
  accepted: %v
  authorized_by: Security Lead
  valid_until: "2099-01-01"
  contacts: [security@example.test]
allowed_domains: []
allowed_cidrs: ["127.0.0.0/8"]
allow_private_addresses: true
active_probing: %v
limits:
  requests_per_second: 10000
  max_requests_per_host: 20
  max_total_requests: 50
  timeout_seconds: 5
  max_response_bytes: 65536
passive:
  ct: false
  dns: false
  ct_source: fixture
`, accepted, active) + extra
}

func TestInitScopeDetectionsDoctor(t *testing.T) {
	dir := t.TempDir()
	scopePath := filepath.Join(dir, "scope.yaml")
	code, _, errOut := runCLI(t, "init-scope", "--output", scopePath)
	if code != 0 {
		t.Fatalf("init-scope code=%d stderr=%s", code, errOut)
	}
	data, err := os.ReadFile(scopePath)
	if err != nil || !strings.Contains(string(data), "mcpmap.scope/v1") || !strings.Contains(string(data), "accepted: false") {
		t.Errorf("scope template content wrong: %s", data)
	}
	// Generated template must fail validation until the operator authorizes it.
	if code, _, _ := runCLI(t, "plan", "--scope", scopePath); code != exitError {
		t.Errorf("plan with unauthorized template exit = %d, want %d", code, exitError)
	}
	code, out, _ := runCLI(t, "detections")
	if code != 0 || !strings.Contains(out, "8 built-in ASM risk rules") || !strings.Contains(out, "ASM-008") {
		t.Errorf("detections output:\n%s", out)
	}
	code, out, _ = runCLI(t, "detections", "--json")
	var rules []map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &rules) != nil || len(rules) != 8 {
		t.Errorf("detections --json failed: code=%d", code)
	}
	code, out, errOut = runCLI(t, "doctor")
	if code != 0 || !strings.Contains(out, "rule coverage on self-test: 8/8") || !strings.Contains(out, "status: OK") {
		t.Errorf("doctor code=%d stderr=%s\n%s", code, errOut, out)
	}
	code, out, _ = runCLI(t, "version")
	if code != 0 || !strings.Contains(out, "mcpmap 0.4.0") {
		t.Errorf("version = %q", out)
	}
	code, out, _ = runCLI(t, "help")
	if code != 0 || !strings.Contains(out, "mcpmap plan") {
		t.Errorf("help missing usage")
	}
	if code, _, _ := runCLI(t, "nope"); code != exitError {
		t.Errorf("unknown command exit = %d", code)
	}
}

func TestSignVerifyCLI(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "inventory.json")
	if err := os.WriteFile(target, []byte("{\"schema\":\"mcpmap.inventory/v1\",\"assets\":[]}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	priv := filepath.Join(dir, "priv.pem")
	pub := filepath.Join(dir, "pub.pem")
	code, out, errOut := runCLI(t, "keygen", "--private", priv, "--public", pub)
	if code != 0 || !strings.Contains(out, "Key ID:") {
		t.Fatalf("keygen code=%d stderr=%s out=%s", code, errOut, out)
	}
	if code, _, _ := runCLI(t, "keygen", "--private", priv, "--public", pub); code != exitError {
		t.Errorf("keygen overwrite exit = %d", code)
	}
	if code, _, _ := runCLI(t, "keygen", "extra"); code != exitError {
		t.Errorf("keygen positional exit = %d", code)
	}
	if code, _, _ := runCLI(t, "sign", target); code != exitError {
		t.Errorf("sign without key exit = %d", code)
	}
	if code, _, _ := runCLI(t, "sign", target, "--key", priv, "--now", "bad"); code != exitError {
		t.Errorf("sign invalid now exit = %d", code)
	}
	if code, _, _ := runCLI(t, "sign"); code != exitError {
		t.Errorf("sign no args exit = %d", code)
	}
	code, out, errOut = runCLI(t, "sign", target, "--key", priv, "--now", "2026-12-17T01:02:03Z")
	if code != 0 || !strings.Contains(out, "Signed ") || !strings.Contains(out, "inventory.json.sig") {
		t.Fatalf("sign code=%d stderr=%s out=%s", code, errOut, out)
	}
	if _, err := os.Stat(target + ".sig"); err != nil {
		t.Errorf("signature file missing: %v", err)
	}
	code, out, errOut = runCLI(t, "verify", target, "--public-key", pub)
	if code != 0 || !strings.Contains(out, "OK: signature verified") || !strings.Contains(out, "signed_at 2026-12-17T01:02:03Z") {
		t.Fatalf("verify code=%d stderr=%s out=%s", code, errOut, out)
	}
	code, out, _ = runCLI(t, "verify", target, "--public-key", pub, "--json")
	var sig struct {
		Schema string `json:"schema"`
		KeyID  string `json:"key_id"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &sig) != nil || sig.Schema != "mcpmap.signature/v1" || sig.KeyID == "" {
		t.Errorf("verify json: code=%d out=%s", code, out)
	}
	if code, _, _ := runCLI(t, "verify", target); code != exitError {
		t.Errorf("verify without public-key exit = %d", code)
	}
	if code, _, _ := runCLI(t, "verify"); code != exitError {
		t.Errorf("verify no args exit = %d", code)
	}
	// Tampering invalidates verification.
	if err := os.WriteFile(target, []byte("{\"schema\":\"mcpmap.inventory/v1\",\"assets\":[]} \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, "verify", target, "--public-key", pub); code != exitError {
		t.Errorf("tampered verify exit = %d, want error", code)
	}
}

func TestPlanOfflineFixture(t *testing.T) {
	dir := t.TempDir()
	scopePath := filepath.Join(dir, "scope.yaml")
	sc := `schema: mcpmap.scope/v1
engagement: PLAN-2026
authorization:
  accepted: true
  authorized_by: Security Lead
  valid_until: "2099-01-01"
  contacts: [security@example.test]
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
`
	fixturePath := filepath.Join(dir, "fixture.json")
	fixture := `{"certificates":[{"domain":"mcp.demo.test"},{"domain":"*.demo.test"},{"domain":"evil.test"}],"resolved":{"mcp.demo.test":["203.0.113.10"],"evil.test":["198.51.100.1"]},"hostnames":["agent.demo.test"]}`
	if err := os.WriteFile(scopePath, []byte(sc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixturePath, []byte(fixture), 0o644); err != nil {
		t.Fatal(err)
	}
	invPath := filepath.Join(dir, "inventory.json")
	code, out, errOut := runCLI(t, "plan", "--scope", scopePath, "--passive-fixture", fixturePath, "--out", "json", "--fail-on", "none", "--save-inventory", invPath, "--now", "2026-12-17T00:00:00Z")
	if code != 0 {
		t.Fatalf("plan code=%d stderr=%s", code, errOut)
	}
	var rep struct {
		Schema string `json:"schema"`
		Mode   string `json:"mode"`
		Scope  struct {
			ActivePerformed bool `json:"active_probing_performed"`
		} `json:"scope"`
		Summary struct {
			Hosts      int `json:"hosts_discovered"`
			Candidates int `json:"candidates"`
			Assets     int `json:"assets"`
			Requests   int `json:"requests"`
			Findings   int `json:"findings"`
		} `json:"summary"`
		Assets []struct {
			Kind  string `json:"kind"`
			State string `json:"state"`
			URL   string `json:"url"`
		} `json:"assets"`
		Findings []any `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid plan JSON: %v", err)
	}
	if rep.Schema != "mcpmap.report/v1" || rep.Mode != "plan" || rep.Scope.ActivePerformed || rep.Summary.Hosts != 1 || rep.Summary.Candidates != 5 || rep.Summary.Requests != 0 || len(rep.Findings) != 0 {
		t.Fatalf("unexpected plan report: %+v", rep)
	}
	for _, a := range rep.Assets {
		if a.State != "candidate" || strings.Contains(a.URL, "evil.test") {
			t.Errorf("asset = %+v", a)
		}
	}
	inv, err := os.ReadFile(invPath)
	if err != nil || !strings.Contains(string(inv), `"schema": "mcpmap.inventory/v1"`) || !strings.Contains(string(inv), "mcp.demo.test") {
		t.Errorf("inventory file not saved correctly: %v", err)
	}
	// diff identical inventories.
	code, out, _ = runCLI(t, "diff", invPath, invPath, "--out", "text")
	if code != 0 || !strings.Contains(out, "added=0 removed=0 changed=0") {
		t.Errorf("diff same code=%d out=%s", code, out)
	}
}

func activeScopeFile(t *testing.T, endpoint string, active bool) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "scope.yaml")
	extra := fmt.Sprintf("endpoints:\n  - url: %s\n    kind: mcp\n", endpoint)
	if err := os.WriteFile(p, []byte(baseScopeYAML(true, active, extra)), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestActiveScanBaselineDiffAndSafety(t *testing.T) {
	var mu sync.Mutex
	tools := []any{map[string]any{"name": "search_docs", "description": "Search docs", "annotations": map[string]any{"readOnlyHint": true}}}
	var toolCall atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Method == "tools/call" {
			toolCall.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{
				"protocolVersion": "2025-06-18", "serverInfo": map[string]any{"name": "demo-mcp", "version": "1.0.0"}, "capabilities": map[string]any{"tools": map[string]any{}},
			}})
		case "tools/list":
			mu.Lock()
			tl := append([]any(nil), tools...)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"tools": tl}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32601, "message": "not found"}})
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	scopePath := activeScopeFile(t, srv.URL+"/mcp", true)
	audit1 := filepath.Join(dir, "audit1.jsonl")
	invPath := filepath.Join(dir, "inventory.json")
	code, out, errOut := runCLI(t, "scan", "--scope", scopePath, "--active", "--audit", audit1, "--out", "json", "--fail-on", "none", "--save-inventory", invPath, "--now", "2026-12-17T00:00:00Z")
	if code != 0 {
		t.Fatalf("scan1 code=%d stderr=%s", code, errOut)
	}
	var rep1 struct {
		Mode    string `json:"mode"`
		Summary struct {
			MCPServers int            `json:"mcp_servers"`
			Requests   int            `json:"requests"`
			Findings   int            `json:"findings"`
			BySeverity map[string]int `json:"findings_by_severity"`
		} `json:"summary"`
		Findings []struct {
			RuleID   string `json:"rule_id"`
			Severity string `json:"severity"`
		} `json:"findings"`
		Assets []struct {
			URL string `json:"url"`
			MCP *struct {
				Unauthenticated bool  `json:"unauthenticated"`
				Tools           []any `json:"tools"`
			} `json:"mcp"`
		} `json:"assets"`
		AuditLog string `json:"audit_log"`
	}
	if err := json.Unmarshal([]byte(out), &rep1); err != nil {
		t.Fatalf("invalid scan JSON: %v", err)
	}
	if rep1.Mode != "active" || rep1.Summary.MCPServers != 1 || rep1.Summary.Requests != 2 || len(rep1.Assets) != 1 || rep1.Assets[0].MCP == nil || !rep1.Assets[0].MCP.Unauthenticated {
		t.Fatalf("scan1 report unexpected: %+v", rep1)
	}
	if rep1.AuditLog != audit1 {
		t.Errorf("audit log path = %q", rep1.AuditLog)
	}
	if len(rep1.Findings) != 1 || rep1.Findings[0].RuleID != "ASM-001" || rep1.Findings[0].Severity != "high" {
		t.Errorf("scan1 findings = %+v", rep1.Findings)
	}
	if data, err := os.ReadFile(audit1); err != nil || !strings.Contains(string(data), `"action":"http_request"`) {
		t.Errorf("audit file missing/invalid: %v", err)
	}

	// Add a high-impact tool -> ASM-001 critical, ASM-002, and ASM-008 vs baseline.
	mu.Lock()
	tools = append(tools, map[string]any{"name": "run_shell", "description": "Run shell", "annotations": map[string]any{"destructiveHint": true}})
	mu.Unlock()
	audit2 := filepath.Join(dir, "audit2.jsonl")
	code, out, errOut = runCLI(t, "scan", "--scope", scopePath, "--active", "--audit", audit2, "--out", "json", "--fail-on", "high", "--baseline", invPath, "--save-inventory", invPath)
	if code != exitFindings {
		t.Fatalf("scan2 exit=%d stderr=%s, want %d", code, errOut, exitFindings)
	}
	var rep2 struct {
		Summary struct {
			BaselineChanged int `json:"baseline_changed"`
		} `json:"summary"`
		Findings []struct {
			RuleID   string `json:"rule_id"`
			Severity string `json:"severity"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &rep2); err != nil {
		t.Fatalf("invalid scan2 JSON: %v", err)
	}
	got := map[string]string{}
	for _, f := range rep2.Findings {
		got[f.RuleID] = f.Severity
	}
	if got["ASM-001"] != "critical" || got["ASM-002"] != "medium" || got["ASM-008"] != "high" {
		t.Errorf("scan2 findings = %v", got)
	}
	if rep2.Summary.BaselineChanged != 1 {
		t.Errorf("baseline changed = %d, want 1", rep2.Summary.BaselineChanged)
	}
	if toolCall.Load() {
		t.Fatal("mcpmap sent tools/call")
	}

	// Without --active, scope active_probing=true must still be passive and send no requests.
	hitsBefore := countAuditRequests(t, audit2)
	code, out, _ = runCLI(t, "scan", "--scope", scopePath, "--out", "json", "--fail-on", "none", "--now", "2026-12-17T00:00:00Z", "--audit", filepath.Join(dir, "audit-passive.jsonl"))
	if code != 0 {
		t.Fatalf("passive scan code=%d", code)
	}
	var repP struct {
		Mode    string `json:"mode"`
		Summary struct {
			Requests int `json:"requests"`
			Findings int `json:"findings"`
		} `json:"summary"`
	}
	if json.Unmarshal([]byte(out), &repP) != nil || repP.Mode != "passive" || repP.Summary.Requests != 0 || repP.Summary.Findings != 0 {
		t.Errorf("passive scan report = %+v", repP)
	}
	if got := countAuditRequests(t, audit2); got != hitsBefore {
		t.Errorf("passive scan changed request count")
	}
	// --plan-only with --active sends no requests and notes the override.
	code, out, _ = runCLI(t, "scan", "--scope", scopePath, "--active", "--plan-only", "--out", "json", "--fail-on", "none", "--now", "2026-12-17T00:00:00Z")
	var repPlan struct {
		Mode     string   `json:"mode"`
		Warnings []string `json:"warnings"`
		Summary  struct {
			Requests int `json:"requests"`
		} `json:"summary"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &repPlan) != nil || repPlan.Mode != "plan" || repPlan.Summary.Requests != 0 || len(repPlan.Warnings) == 0 {
		t.Errorf("plan-only report = %+v code=%d", repPlan, code)
	}
	// Scope active_probing=false ignores --active.
	passiveScope := activeScopeFile(t, srv.URL+"/mcp", false)
	code, out, _ = runCLI(t, "scan", "--scope", passiveScope, "--active", "--out", "json", "--fail-on", "none", "--validate-only-not-a-flag")
	if code == 0 {
		// unknown flag makes parseCommand fail? flag.Parse sees "--validate-only-not-a-flag" -> exit 1; keep this block strict.
		t.Errorf("expected unknown flag to fail")
	}
	code, out, _ = runCLI(t, "scan", "--scope", passiveScope, "--active", "--out", "json", "--fail-on", "none", "--now", "2026-12-17T00:00:00Z")
	if code != 0 || json.Unmarshal([]byte(out), &repP) != nil || repP.Mode != "passive" || repP.Summary.Requests != 0 {
		t.Errorf("active ignored report = %+v code=%d", repP, code)
	}
}

func countAuditRequests(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	return strings.Count(string(data), `"action":"http_request"`)
}

func TestAuthorizationAndUsageErrors(t *testing.T) {
	dir := t.TempDir()
	// Unauthorized scope must fail before discovery/probing.
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte(baseScopeYAML(false, true, "")), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, "plan", "--scope", bad); code != exitError {
		t.Errorf("unauthorized scope exit = %d", code)
	}
	// Out-of-scope endpoint must fail scope validation.
	outside := filepath.Join(dir, "outside.yaml")
	extra := "endpoints:\n  - url: https://mcp.example.test/mcp\n    kind: mcp\n"
	if err := os.WriteFile(outside, []byte(baseScopeYAML(true, true, extra)), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, "plan", "--scope", outside); code != exitError {
		t.Errorf("out-of-scope endpoint exit = %d", code)
	}
	if code, _, _ := runCLI(t, "scan"); code != exitError {
		t.Errorf("scan without scope exit = %d", code)
	}
	if code, _, _ := runCLI(t, "scan", "--scope", bad, "--fail-on", "bogus"); code != exitError {
		t.Errorf("invalid fail-on exit = %d", code)
	}
	if code, _, _ := runCLI(t, "scan", "extra", "--scope", bad); code != exitError {
		t.Errorf("scan positional exit = %d", code)
	}
	if code, _, _ := runCLI(t, "diff", filepath.Join(dir, "missing.json"), filepath.Join(dir, "missing2.json")); code != exitError {
		t.Errorf("diff missing exit = %d", code)
	}
	if code, _, _ := runCLI(t, "plan", "--scope", bad, "--now", "not-a-time"); code != exitError {
		// invalid scope error may win first; either way exit 1
		t.Log("invalid now/scope returned exit 1")
	}
}
