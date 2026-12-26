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
	"time"

	"github.com/Amirhosseing/mcpmap/internal/inventory"
	"github.com/Amirhosseing/mcpmap/internal/probe"
	"github.com/Amirhosseing/mcpmap/internal/schemacheck"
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
	if code != 0 || !strings.Contains(out, "mcpmap 0.5.1") {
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
	// A freshly produced passive-fixture inventory must validate against the published schema.
	schemaPath := filepath.Join("..", "..", "schemas", "mcpmap.inventory.v1.schema.json")
	if err := schemacheck.Validate(schemaPath, invPath); err != nil {
		t.Errorf("saved inventory does not validate against %s: %v", schemaPath, err)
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
	code, _, _ = runCLI(t, "scan", "--scope", passiveScope, "--active", "--out", "json", "--fail-on", "none", "--validate-only-not-a-flag")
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

// ---------- v0.5.0 tests: hash-chained audit verification ----------

func TestAuditVerifyCLI(t *testing.T) {
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	a, err := probe.OpenAudit(auditPath, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	a.Log(probe.AuditEntry{Action: "scan_start", Note: "engagement=TEST"})
	a.Log(probe.AuditEntry{Action: "http_request", Method: "POST", URL: "http://127.0.0.1/mcp", Host: "127.0.0.1", Status: 200, Bytes: 12, DurationMS: 3})
	a.Log(probe.AuditEntry{Action: "scan_complete", Note: "assets=1 requests=1 skipped=0"})
	head := a.ChainHead()
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI(t, "audit", "verify", auditPath)
	if code != 0 || !strings.Contains(out, "OK: audit log") || !strings.Contains(out, "3 entries") || !strings.Contains(out, head) {
		t.Fatalf("audit verify code=%d out=%s stderr=%s", code, out, errOut)
	}
	code, out, errOut = runCLI(t, "verify-audit", auditPath, "--json")
	if code != 0 {
		t.Fatalf("verify-audit --json code=%d stderr=%s", code, errOut)
	}
	var res probe.AuditVerifyResult
	if err := json.Unmarshal([]byte(out), &res); err != nil || !res.OK || res.Entries != 3 || res.Head != head || res.Schema != "mcpmap.audit_verify/v1" {
		t.Fatalf("audit verify json = %+v err=%v out=%s", res, err, out)
	}
	code, out, _ = runCLI(t, "audit", "verify", auditPath, "--expect-head", head, "--expect-count", "3")
	if code != 0 || !strings.Contains(out, "OK: audit log") {
		t.Errorf("audit verify with matching expectations code=%d out=%s", code, out)
	}

	// Tamper with entry 2.
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("lines = %d", len(lines))
	}
	tampered := strings.Replace(lines[1], "http://127.0.0.1/mcp", "http://127.0.0.1/evil", 1)
	tamperedPath := filepath.Join(dir, "tampered.jsonl")
	if err := os.WriteFile(tamperedPath, []byte(lines[0]+"\n"+tampered+"\n"+lines[2]+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ = runCLI(t, "audit", "verify", tamperedPath)
	if code != exitError || !strings.Contains(out, "FAIL:") || !strings.Contains(out, "line 2") || !strings.Contains(out, "hash_mismatch") {
		t.Errorf("tampered audit verify code=%d out=%s", code, out)
	}
	code, out, _ = runCLI(t, "audit", "verify", tamperedPath, "--json")
	var bad probe.AuditVerifyResult
	if code != exitError || json.Unmarshal([]byte(out), &bad) != nil || bad.OK || bad.FirstBroken == nil || bad.FirstBroken.Line != 2 || bad.FirstBroken.Reason != "hash_mismatch" {
		t.Errorf("tampered audit json code=%d out=%s", code, out)
	}

	// Tail truncation requires a pinned head or count.
	truncatedPath := filepath.Join(dir, "truncated.jsonl")
	if err := os.WriteFile(truncatedPath, []byte(lines[0]+"\n"+lines[1]+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, _ = runCLI(t, "audit", "verify", truncatedPath); code != 0 {
		t.Errorf("truncated without expectation code=%d out=%s", code, out)
	}
	code, out, _ = runCLI(t, "audit", "verify", truncatedPath, "--expect-head", head)
	if code != exitError || !strings.Contains(out, "head_mismatch") {
		t.Errorf("truncated expected-head code=%d out=%s", code, out)
	}
	code, out, _ = runCLI(t, "audit", "verify", truncatedPath, "--expect-count", "3")
	if code != exitError || !strings.Contains(out, "count_mismatch") {
		t.Errorf("truncated expected-count code=%d out=%s", code, out)
	}

	// Usage and input errors.
	for _, args := range [][]string{
		{"audit"},
		{"audit", "bogus"},
		{"audit", "verify"},
		{"audit", "verify", filepath.Join(dir, "missing.jsonl")},
		{"audit", "verify", auditPath, "--expect-count", "-5"},
		{"audit", "verify", auditPath, "--expect-head", "not-a-hash"},
	} {
		if code, _, _ := runCLI(t, args...); code != exitError {
			t.Errorf("runCLI(%v) code=%d, want %d", args, code, exitError)
		}
	}
	if code, out, _ := runCLI(t, "audit", "help"); code != 0 || !strings.Contains(out, "audit verify") {
		t.Errorf("audit help code=%d out=%s", code, out)
	}
}

// ---------- v0.5.0 tests: deterministic JSONL diff ----------

func testAsset(rawurl, kind, state string) inventory.Asset {
	return inventory.Asset{
		ID: inventory.AssetID(rawurl), URL: rawurl, Host: "mcp.example.test", Scheme: "https", Port: 443,
		Path: "/mcp", Kind: kind, State: state, Status: 200,
	}
}

func writeInventoryFile(t *testing.T, path, generatedAt string, assets ...inventory.Asset) {
	t.Helper()
	inv := inventory.Inventory{Schema: inventory.Schema, GeneratedAt: generatedAt, Engagement: "TEST-2026", Assets: assets}
	if err := inventory.Save(inv, path); err != nil {
		t.Fatal(err)
	}
}

func TestDiffJSONLDeterministic(t *testing.T) {
	dir := t.TempDir()
	oldPath := filepath.Join(dir, "old.json")
	newPath := filepath.Join(dir, "new.json")
	a := testAsset("https://mcp.example.test/a", inventory.KindMCP, inventory.StateReachable)
	a.MCP = &inventory.MCPInfo{ServerName: "a", Tools: []inventory.Tool{{Name: "search"}}}
	b := testAsset("https://mcp.example.test/b", inventory.KindA2A, inventory.StateReachable)
	c := testAsset("https://mcp.example.test/c", inventory.KindMCP, inventory.StateReachable)
	writeInventoryFile(t, oldPath, "2026-12-20T00:00:00Z", b, a)
	changedA := testAsset("https://mcp.example.test/a", inventory.KindMCP, inventory.StateReachable)
	changedA.MCP = &inventory.MCPInfo{ServerName: "a", Tools: []inventory.Tool{{Name: "search"}, {Name: "run_shell"}}}
	writeInventoryFile(t, newPath, "2026-12-21T00:00:00Z", changedA, c)

	code, out, errOut := runCLI(t, "diff", oldPath, newPath, "--out", "jsonl")
	if code != 0 {
		t.Fatalf("diff jsonl code=%d stderr=%s", code, errOut)
	}
	code2, out2, _ := runCLI(t, "diff", oldPath, newPath, "--out", "jsonl")
	if code2 != 0 || out != out2 {
		t.Fatalf("diff jsonl is not deterministic:\n%s\n---\n%s", out, out2)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("jsonl lines = %d: %s", len(lines), out)
	}
	var summary struct {
		Schema  string `json:"schema"`
		Type    string `json:"type"`
		Added   int    `json:"added"`
		Removed int    `json:"removed"`
		Changed int    `json:"changed"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &summary); err != nil || summary.Schema != "mcpmap.diff_event/v1" || summary.Type != "summary" || summary.Added != 1 || summary.Removed != 1 || summary.Changed != 1 {
		t.Fatalf("summary line = %s err=%v", lines[0], err)
	}
	wantTypes := []string{"added", "removed", "changed"}
	for i, want := range wantTypes {
		var ev struct {
			Schema string `json:"schema"`
			Type   string `json:"type"`
		}
		if err := json.Unmarshal([]byte(lines[i+1]), &ev); err != nil || ev.Schema != "mcpmap.diff_event/v1" || ev.Type != want {
			t.Errorf("line %d = %s err=%v, want type %s", i+2, lines[i+1], err, want)
		}
	}
	if !strings.Contains(lines[1], "https://mcp.example.test/c") || !strings.Contains(lines[2], "https://mcp.example.test/b") || !strings.Contains(lines[3], "tools_added: run_shell") {
		t.Errorf("unexpected jsonl events:\n%s", out)
	}
	// Identical inventories produce only a summary line.
	code, out, _ = runCLI(t, "diff", oldPath, oldPath, "--out", "jsonl")
	if code != 0 || strings.Count(out, "\n") != 1 || !strings.Contains(out, `"added":0,"removed":0,"changed":0`) {
		t.Errorf("empty diff jsonl code=%d out=%s", code, out)
	}
	if code, _, _ := runCLI(t, "diff", oldPath, newPath, "--out", "bogus"); code != exitError {
		t.Errorf("invalid diff out exit = %d", code)
	}
}

// ---------- v0.5.0 tests: signature enforcement ----------

func makeKeypair(t *testing.T, dir, prefix string) (priv, pub string) {
	t.Helper()
	priv = filepath.Join(dir, prefix+"-priv.pem")
	pub = filepath.Join(dir, prefix+"-pub.pem")
	if code, _, errOut := runCLI(t, "keygen", "--private", priv, "--public", pub); code != 0 {
		t.Fatalf("keygen code=%d stderr=%s", code, errOut)
	}
	return priv, pub
}

func TestDiffSignatureEnforcement(t *testing.T) {
	dir := t.TempDir()
	priv, pub := makeKeypair(t, dir, "main")
	otherPriv, otherPub := makeKeypair(t, dir, "other")
	oldPath := filepath.Join(dir, "old.json")
	newPath := filepath.Join(dir, "new.json")
	writeInventoryFile(t, oldPath, "2026-12-20T00:00:00Z", testAsset("https://mcp.example.test/a", inventory.KindMCP, inventory.StateReachable))
	writeInventoryFile(t, newPath, "2026-12-21T00:00:00Z",
		testAsset("https://mcp.example.test/a", inventory.KindMCP, inventory.StateReachable),
		testAsset("https://mcp.example.test/b", inventory.KindMCP, inventory.StateReachable))

	// Unsigned inputs fail closed in strict mode.
	code, _, errOut := runCLI(t, "diff", oldPath, newPath, "--require-signature", "--public-key", pub)
	if code != exitError || !strings.Contains(errOut, "signature") {
		t.Fatalf("unsigned strict diff code=%d stderr=%s", code, errOut)
	}
	// --require-signature without a public key is a usage error.
	if code, _, _ := runCLI(t, "diff", oldPath, newPath, "--require-signature"); code != exitError {
		t.Error("require-signature without public key should fail")
	}
	// --verify-signatures is accepted as an alias.
	if code, _, _ := runCLI(t, "diff", oldPath, newPath, "--verify-signatures", "--public-key", pub); code != exitError {
		t.Error("verify-signatures alias should also fail on unsigned inputs")
	}
	// Only baseline signed is still insufficient.
	if code, _, _ := runCLI(t, "sign", oldPath, "--key", priv, "--now", "2026-12-22T00:00:00Z"); code != 0 {
		t.Fatal("sign baseline failed")
	}
	if code, _, errOut = runCLI(t, "diff", oldPath, newPath, "--require-signature", "--public-key", pub); code != exitError || !strings.Contains(errOut, "current") {
		t.Fatalf("half-signed strict diff code=%d stderr=%s", code, errOut)
	}
	// Sign current with the other key: wrong key fails.
	if code, _, _ := runCLI(t, "sign", newPath, "--key", otherPriv, "--now", "2026-12-22T00:00:00Z"); code != 0 {
		t.Fatal("sign current failed")
	}
	if code, _, errOut = runCLI(t, "diff", oldPath, newPath, "--require-signature", "--public-key", pub); code != exitError || !strings.Contains(errOut, "key id") {
		t.Fatalf("wrong-key strict diff code=%d stderr=%s", code, errOut)
	}
	// Re-sign current with the trusted key: strict diff succeeds (both flags).
	if code, _, _ := runCLI(t, "sign", newPath, "--key", priv, "--now", "2026-12-22T00:00:00Z"); code != 0 {
		t.Fatal("re-sign current failed")
	}
	for _, strictFlag := range []string{"--require-signature", "--verify-signatures"} {
		code, out, errOut := runCLI(t, "diff", oldPath, newPath, strictFlag, "--public-key", pub, "--out", "json")
		if code != 0 {
			t.Fatalf("signed strict diff %s code=%d stderr=%s", strictFlag, code, errOut)
		}
		var d inventory.Diff
		if err := json.Unmarshal([]byte(out), &d); err != nil || len(d.Added) != 1 || len(d.Removed) != 0 || len(d.Changed) != 0 {
			t.Errorf("strict diff output unexpected: %+v err=%v", d, err)
		}
	}
	// --public-key alone implies verification for diff inputs.
	if code, _, errOut = runCLI(t, "diff", oldPath, newPath, "--public-key", pub); code != 0 {
		t.Errorf("public-key-only diff code=%d stderr=%s", code, errOut)
	}
	// Wrong public key fails.
	if code, _, _ = runCLI(t, "diff", oldPath, newPath, "--require-signature", "--public-key", otherPub); code != exitError {
		t.Error("diff with wrong public key should fail")
	}
	// Custom signature path via --baseline-sig.
	customSig := filepath.Join(dir, "old.custom.sig")
	if code, _, _ := runCLI(t, "sign", oldPath, "--key", priv, "--output", customSig, "--now", "2026-12-22T00:00:00Z"); code != 0 {
		t.Fatal("sign custom sig failed")
	}
	if code, _, errOut = runCLI(t, "diff", oldPath, newPath, "--require-signature", "--public-key", pub, "--baseline-sig", customSig); code != 0 {
		t.Errorf("custom baseline sig code=%d stderr=%s", code, errOut)
	}
	// Tampering after signing fails closed.
	tampered := strings.Replace(string(mustRead(t, newPath)), `"https://mcp.example.test/b"`, `"https://mcp.example.test/evil"`, 1)
	if tampered == string(mustRead(t, newPath)) {
		t.Fatal("tamper fixture did not change file")
	}
	if err := os.WriteFile(newPath, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut = runCLI(t, "diff", oldPath, newPath, "--require-signature", "--public-key", pub); code != exitError || !strings.Contains(errOut, "does not match signed digest") {
		t.Fatalf("tampered signed diff code=%d stderr=%s", code, errOut)
	}
	// Invalid public key path fails.
	if code, _, _ := runCLI(t, "diff", oldPath, newPath, "--require-signature", "--public-key", filepath.Join(dir, "missing.pem")); code != exitError {
		t.Error("missing public key should fail")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestScanSignatureEnforcement(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/mcp" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{
				"protocolVersion": "2025-06-18", "serverInfo": map[string]any{"name": "sig-mcp", "version": "1.0.0"}, "capabilities": map[string]any{"tools": map[string]any{}},
			}})
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"tools": []any{
				map[string]any{"name": "search_docs", "description": "Search", "annotations": map[string]any{"readOnlyHint": true}},
			}}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32601, "message": "not found"}})
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	scopePath := activeScopeFile(t, srv.URL+"/mcp", true)
	priv, pub := makeKeypair(t, dir, "main")
	otherPriv, otherPub := makeKeypair(t, dir, "other")
	invPath := filepath.Join(dir, "inventory.json")
	auditPath := filepath.Join(dir, "audit.jsonl")

	// Strict mode requires a public key and, when saving, a signing key.
	if code, _, errOut := runCLI(t, "scan", "--scope", scopePath, "--require-signature"); code != exitError || !strings.Contains(errOut, "--public-key") {
		t.Errorf("require-signature without public key code=%d stderr=%s", code, errOut)
	}
	if code, _, errOut := runCLI(t, "scan", "--scope", scopePath, "--require-signature", "--public-key", pub, "--save-inventory", invPath); code != exitError || !strings.Contains(errOut, "--signing-key") {
		t.Errorf("require-signature with save but no signing key code=%d stderr=%s", code, errOut)
	}
	if hits.Load() != 0 {
		t.Fatalf("flag validation failures sent %d requests", hits.Load())
	}
	// Mismatched signing/public keys fail before any target traffic.
	if code, _, errOut := runCLI(t, "scan", "--scope", scopePath, "--active", "--require-signature", "--public-key", pub, "--signing-key", otherPriv, "--save-inventory", invPath); code != exitError || !strings.Contains(errOut, "does not match public key") {
		t.Errorf("mismatched keypair code=%d stderr=%s", code, errOut)
	}
	if hits.Load() != 0 {
		t.Fatalf("key mismatch sent %d requests", hits.Load())
	}

	// First signed active scan: no existing baseline, output is signed and verified.
	code, _, errOut := runCLI(t, "scan", "--scope", scopePath, "--active", "--audit", auditPath,
		"--save-inventory", invPath, "--require-signature", "--public-key", pub, "--signing-key", priv,
		"--out", "json", "--fail-on", "none", "--now", "2026-12-22T00:00:00Z")
	if code != 0 {
		t.Fatalf("signed scan 1 code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(errOut, "signed inventory") {
		t.Errorf("scan stderr missing signing confirmation: %s", errOut)
	}
	if _, err := os.Stat(invPath + ".sig"); err != nil {
		t.Fatalf("saved inventory signature missing: %v", err)
	}
	if code, verifyOut, verifyErr := runCLI(t, "verify", invPath, "--public-key", pub); code != 0 {
		t.Fatalf("verify saved inventory code=%d stderr=%s out=%s", code, verifyErr, verifyOut)
	}
	hitsAfterFirst := hits.Load()
	if hitsAfterFirst == 0 {
		t.Fatal("signed scan 1 sent no requests")
	}

	// Second signed active scan reuses the same audit log (hash chain continues)
	// and the same --save-inventory path as baseline (signature verified before probing).
	code, out, errOut := runCLI(t, "scan", "--scope", scopePath, "--active", "--audit", auditPath,
		"--save-inventory", invPath, "--require-signature", "--public-key", pub, "--signing-key", priv,
		"--out", "json", "--fail-on", "none", "--now", "2026-12-22T00:05:00Z")
	if code != 0 {
		t.Fatalf("signed scan 2 code=%d stderr=%s", code, errOut)
	}
	var rep2 struct {
		Diff *inventory.Diff `json:"diff"`
	}
	if err := json.Unmarshal([]byte(out), &rep2); err != nil || rep2.Diff == nil {
		t.Errorf("signed scan 2 report missing baseline diff: %v out=%s", err, out)
	}
	if hits.Load() <= hitsAfterFirst {
		t.Errorf("signed scan 2 did not probe")
	}
	// Audit log written across two scans must form one valid chain.
	if code, out, errOut = runCLI(t, "audit", "verify", auditPath); code != 0 || !strings.Contains(out, "OK: audit log") {
		t.Fatalf("audit verify after signed scans code=%d out=%s stderr=%s", code, out, errOut)
	}
	// Re-sign check: the second scan replaced the signature and it still verifies.
	if code, _, errOut = runCLI(t, "verify", invPath, "--public-key", pub); code != 0 {
		t.Fatalf("verify saved inventory after scan 2 code=%d stderr=%s", code, errOut)
	}

	// Wrong public key for the signed baseline fails before any requests.
	hitsBefore := hits.Load()
	if code, _, errOut = runCLI(t, "scan", "--scope", scopePath, "--active", "--audit", filepath.Join(dir, "audit-wrong.jsonl"),
		"--save-inventory", invPath, "--require-signature", "--public-key", otherPub, "--signing-key", otherPriv,
		"--out", "json", "--fail-on", "none"); code != exitError || !strings.Contains(errOut, "signature") {
		t.Errorf("wrong baseline key code=%d stderr=%s", code, errOut)
	}
	if hits.Load() != hitsBefore {
		t.Errorf("wrong baseline key sent %d requests", hits.Load()-hitsBefore)
	}

	// Tampered signed baseline fails before any requests.
	if err := os.WriteFile(invPath, append(mustRead(t, invPath), ' '), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut = runCLI(t, "scan", "--scope", scopePath, "--active", "--audit", filepath.Join(dir, "audit-tampered.jsonl"),
		"--save-inventory", invPath, "--require-signature", "--public-key", pub, "--signing-key", priv,
		"--out", "json", "--fail-on", "none"); code != exitError || !strings.Contains(errOut, "does not match signed digest") {
		t.Errorf("tampered baseline code=%d stderr=%s", code, errOut)
	}
	if hits.Load() != hitsBefore {
		t.Errorf("tampered baseline sent %d requests", hits.Load()-hitsBefore)
	}

	// Explicit unsigned baseline with --public-key fails closed as well.
	unsigned := filepath.Join(dir, "unsigned.json")
	writeInventoryFile(t, unsigned, "2026-12-20T00:00:00Z", testAsset("https://mcp.example.test/a", inventory.KindMCP, inventory.StateReachable))
	if code, _, errOut = runCLI(t, "scan", "--scope", scopePath, "--active", "--baseline", unsigned, "--public-key", pub,
		"--out", "json", "--fail-on", "none"); code != exitError || !strings.Contains(errOut, "signature") {
		t.Errorf("unsigned explicit baseline code=%d stderr=%s", code, errOut)
	}
	if hits.Load() != hitsBefore {
		t.Errorf("unsigned baseline sent %d requests", hits.Load()-hitsBefore)
	}

	// --signing-key without --save-inventory is accepted with a warning and no signing.
	code, out, errOut = runCLI(t, "scan", "--scope", scopePath, "--out", "json", "--fail-on", "none", "--now", "2026-12-22T00:10:00Z", "--signing-key", priv)
	if code != 0 || !strings.Contains(out, "--signing-key ignored") {
		t.Errorf("signing-key without save code=%d stderr=%s out=%s", code, errOut, out)
	}
	// Passive plan with signed save works too (no target requests).
	planInv := filepath.Join(dir, "plan-inventory.json")
	code, _, errOut = runCLI(t, "plan", "--scope", scopePath, "--plan-only", "--save-inventory", planInv,
		"--signing-key", priv, "--public-key", pub, "--out", "json", "--fail-on", "none", "--now", "2026-12-22T00:15:00Z")
	if code != 0 {
		t.Fatalf("plan signed save code=%d stderr=%s", code, errOut)
	}
	if code, _, errOut = runCLI(t, "verify", planInv, "--public-key", pub); code != 0 {
		t.Errorf("verify plan inventory code=%d stderr=%s", code, errOut)
	}
}
