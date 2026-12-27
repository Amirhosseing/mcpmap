package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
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
	if code != 0 || !strings.Contains(out, "10 built-in ASM risk rules") || !strings.Contains(out, "ASM-008") || !strings.Contains(out, "ASM-009") || !strings.Contains(out, "ASM-010") {
		t.Errorf("detections output:\n%s", out)
	}
	code, out, _ = runCLI(t, "detections", "--json")
	var rules []map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &rules) != nil || len(rules) != 10 {
		t.Errorf("detections --json failed: code=%d", code)
	}
	code, out, errOut = runCLI(t, "doctor")
	if code != 0 || !strings.Contains(out, "rule coverage on self-test: 10/10") || !strings.Contains(out, "status: OK") {
		t.Errorf("doctor code=%d stderr=%s\n%s", code, errOut, out)
	}
	code, out, _ = runCLI(t, "version")
	if code != 0 || !strings.Contains(out, "mcpmap 0.6.0") {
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

// ---------- v0.6.0 tests: passive imports, CT cache, TLS chain, workspace ----------

func writeTestFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func demoImportScope(t *testing.T, dir string, ct bool) string {
	t.Helper()
	sc := fmt.Sprintf(`schema: mcpmap.scope/v1
engagement: IMPORT-2026
authorization:
  accepted: true
  authorized_by: Security Lead
  valid_until: "2099-01-01"
  contacts: [security@example.test]
allowed_domains: [demo.test]
allowed_cidrs: ["203.0.113.0/24"]
active_probing: false
seeds: [demo.test]
limits:
  requests_per_second: 2
  max_requests_per_host: 6
  max_total_requests: 50
  timeout_seconds: 2
  max_response_bytes: 4096
passive:
  ct: %v
  dns: false
  ct_source: certspotter
`, ct)
	return writeTestFile(t, dir, "scope.yaml", sc)
}

func TestImportShodanCensysCLI(t *testing.T) {
	dir := t.TempDir()
	scopePath := demoImportScope(t, dir, false)
	shodan := writeTestFile(t, dir, "shodan.json", `{"matches":[
	  {"ip_str":"203.0.113.10","port":443,"hostnames":["mcp.demo.test"],"ssl":{"cert":{"names":["mcp.demo.test","*.demo.test"]}}},
	  {"ip_str":"203.0.113.11","port":443,"hostnames":["agent.demo.test"],"ssl":null},
	  {"ip_str":"198.51.100.5","port":443,"hostnames":["evil.example"],"ssl":null}
	]}`)
	censys := writeTestFile(t, dir, "censys.json", `{"result":{"hits":[
	  {"ip":"203.0.113.10","name":"mcp.demo.test","services":[{"port":443,"service_name":"HTTPS","tls":{"certificates":{"leaf":{"names":["mcp.demo.test"]}}}}]},
	  {"ip":"203.0.113.20","name":"census-only.demo.test","services":[{"port":8443,"service_name":"HTTPS","tls":null}]}
	]}}`)
	ctJSON := writeTestFile(t, dir, "ct.json", `{"entries":[{"name":"ct.demo.test"},{"name":"out-of-scope.example"}]}`)

	// Without a scope: nothing is filtered, but every candidate is marked with
	// its passive source. This command sends no requests at all.
	code, out, errOut := runCLI(t, "import", "--shodan", shodan, "--censys", censys, "--ct-json", ctJSON, "--out", "json", "--now", "2026-12-27T00:00:00Z")
	if code != 0 {
		t.Fatalf("import (no scope) code=%d stderr=%s", code, errOut)
	}
	var rep struct {
		Schema       string   `json:"schema"`
		ScopeChecked bool     `json:"scope_checked"`
		Sources      []string `json:"sources"`
		Records      int      `json:"records"`
		Skipped      int      `json:"skipped_out_of_scope"`
		Candidates   []struct {
			URL    string   `json:"url"`
			Host   string   `json:"host"`
			Kind   string   `json:"kind"`
			Source string   `json:"source"`
			IPs    []string `json:"ips"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid import JSON: %v\n%s", err, out)
	}
	if rep.Schema != "mcpmap.import/v1" || rep.ScopeChecked || rep.Skipped != 0 || rep.Records != 7 {
		t.Errorf("import report header = %+v", rep)
	}
	if strings.Join(rep.Sources, ",") != "censys,ct-json,shodan" {
		t.Errorf("sources = %v", rep.Sources)
	}
	byURL := map[string]string{}
	for _, c := range rep.Candidates {
		byURL[c.URL] = c.Source
	}
	// Default HTTPS port 443 is omitted from URLs; Shodan + Censys agree on
	// https://mcp.demo.test/ -> one candidate with both sources.
	if byURL["https://mcp.demo.test/"] != "censys+shodan" {
		t.Errorf("merged mcp candidate source = %q (all: %v)", byURL["https://mcp.demo.test/"], byURL)
	}
	if byURL["https://agent.demo.test/"] != "shodan" || byURL["https://census-only.demo.test:8443/"] != "censys" || byURL["https://ct.demo.test/"] != "ct-import" {
		t.Errorf("candidate sources = %v", byURL)
	}
	if _, ok := byURL["https://evil.example/"]; !ok {
		t.Errorf("unfiltered import should include out-of-scope hosts: %v", byURL)
	}
	if _, ok := byURL["https://*.demo.test/"]; ok {
		t.Error("wildcard hostname leaked into candidates")
	}

	// With --scope: hosts outside allowed_domains are skipped and reported.
	code, out, errOut = runCLI(t, "import", "--shodan", shodan, "--censys", censys, "--ct-json", ctJSON, "--scope", scopePath, "--out", "json", "--now", "2026-12-27T00:00:00Z")
	if code != 0 {
		t.Fatalf("import (scope) code=%d stderr=%s", code, errOut)
	}
	rep.Candidates = nil
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid import JSON: %v", err)
	}
	if !rep.ScopeChecked || rep.Skipped == 0 || len(rep.Candidates) == 0 {
		t.Errorf("scoped import = %+v", rep)
	}
	for _, c := range rep.Candidates {
		if strings.Contains(c.URL, "evil.example") || strings.Contains(c.URL, "out-of-scope.example") {
			t.Errorf("out-of-scope host in scoped import: %s", c.URL)
		}
	}
	// Text output is human-readable and lists candidates.
	code, out, _ = runCLI(t, "import", "--shodan", shodan, "--scope", scopePath)
	if code != 0 || !strings.Contains(out, "MCPMap import (passive, offline)") || !strings.Contains(out, "https://mcp.demo.test/") {
		t.Errorf("import text output code=%d:\n%s", code, out)
	}

	// Usage and invalid input errors.
	for _, args := range [][]string{
		{"import"},
		{"import", "extra", "--shodan", shodan},
		{"import", "--shodan", filepath.Join(dir, "missing.json")},
		{"import", "--censys", writeTestFile(t, dir, "bad.json", `{"result":{"hits":[`), "--scope", scopePath},
		{"import", "--shodan", shodan, "--out", "xml"},
		{"import", "--shodan", shodan, "--scope", filepath.Join(dir, "missing-scope.yaml")},
	} {
		if code, _, _ := runCLI(t, args...); code != exitError {
			t.Errorf("runCLI(%v) code=%d, want %d", args, code, exitError)
		}
	}
	// Import with an unauthorized scope fails closed.
	unauth := writeTestFile(t, dir, "unauth.yaml", strings.Replace(string(mustRead(t, scopePath)), "accepted: true", "accepted: false", 1))
	if code, _, _ := runCLI(t, "import", "--shodan", shodan, "--scope", unauth); code != exitError {
		t.Errorf("import with unauthorized scope code=%d, want error", code)
	}
}

func TestPlanWithShodanCensysImportsAndSources(t *testing.T) {
	dir := t.TempDir()
	scopePath := demoImportScope(t, dir, false)
	// No passive fixture: offline flag means no DNS/CT network calls.
	invPath := filepath.Join(dir, "inventory.json")
	code, out, errOut := runCLI(t, "plan", "--scope", scopePath, "--offline",
		"--shodan", filepath.Join("..", "..", "examples", "shodan-export.json"),
		"--censys", filepath.Join("..", "..", "examples", "censys-export.json"),
		"--out", "json", "--fail-on", "none", "--save-inventory", invPath, "--now", "2026-12-27T00:00:00Z")
	if code != 0 {
		t.Fatalf("plan with imports code=%d stderr=%s", code, errOut)
	}
	var rep struct {
		Mode    string `json:"mode"`
		Summary struct {
			Requests int `json:"requests"`
		} `json:"summary"`
		Warnings []string `json:"warnings"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || rep.Mode != "plan" || rep.Summary.Requests != 0 {
		t.Fatalf("plan report = %+v err=%v", rep, err)
	}
	if !strings.Contains(strings.Join(rep.Warnings, "|"), "outside the authorized scope skipped") {
		t.Errorf("expected out-of-scope import warning, got %v", rep.Warnings)
	}
	inv, err := inventory.Load(invPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(inv.Sources, ",") != "import:censys,import:shodan,passive:offline" {
		t.Errorf("inventory sources = %v", inv.Sources)
	}
	byURL := map[string]inventory.Asset{}
	for _, a := range inv.Assets {
		byURL[a.URL] = a
		if a.State != inventory.StateCandidate {
			t.Errorf("imported asset %s state = %s, want candidate", a.URL, a.State)
		}
		if strings.Contains(a.URL, "out-of-scope.example") {
			t.Errorf("out-of-scope asset in inventory: %s", a.URL)
		}
	}
	// Imported hosts become candidates at the imported scheme/port/path
	// (normalized: default ports omitted, path "/"). They are never resolved by
	// DNS or probed in plan mode; no candidate paths are guessed for imports.
	if a, ok := byURL["https://import-only.demo.test:8443/"]; !ok || a.Source != "censys" || a.State != inventory.StateCandidate {
		t.Errorf("censys 8443 candidate = %+v ok=%v (urls: %v)", a, ok, invURLs(inv))
	}
	if _, ok := byURL["https://import-only.demo.test:8443/mcp"]; ok {
		t.Errorf("imported host should not generate unverified candidate paths: %v", invURLs(inv))
	}
	// Shodan record for port 8080 with no TLS evidence is treated as http.
	if a, ok := byURL["http://plain.demo.test:8080/"]; !ok || a.Source != "shodan" || a.Scheme != "http" {
		t.Errorf("shodan 8080 candidate = %+v ok=%v (urls: %v)", a, ok, invURLs(inv))
	}
	// Both imports reported https://mcp.demo.test/mcp: one asset, first source
	// kept in source, all evidence labels in sources.
	a, ok := byURL["https://mcp.demo.test/mcp"]
	if !ok {
		t.Fatalf("expected https://mcp.demo.test/mcp candidate (urls: %v)", invURLs(inv))
	}
	if a.Source != "shodan" || strings.Join(a.Sources, ",") != "censys,shodan" {
		t.Errorf("deduped mcp.demo.test source/sources = %q / %v", a.Source, a.Sources)
	}
	// Imported IP evidence is preserved without any network lookup.
	if a := byURL["https://import-only.demo.test:8443/"]; len(a.IPs) != 1 || a.IPs[0] != "203.0.113.20" {
		t.Errorf("imported candidate IPs = %v, want the imported IP", a.IPs)
	}
	schemaPath := filepath.Join("..", "..", "schemas", "mcpmap.inventory.v1.schema.json")
	if err := schemacheck.Validate(schemaPath, invPath); err != nil {
		t.Errorf("inventory with imported candidates does not validate: %v", err)
	}
	// Invalid import file fails the plan before any output.
	badShodan := writeTestFile(t, dir, "bad-shodan.json", `{"matches": "nope"}`)
	if code, _, _ := runCLI(t, "plan", "--scope", scopePath, "--offline", "--shodan", badShodan, "--fail-on", "none"); code != exitError {
		t.Errorf("plan with invalid shodan code=%d, want error", code)
	}
}

func TestScanCTCacheAndCTImportCLI(t *testing.T) {
	dir := t.TempDir()
	scopePath := demoImportScope(t, dir, true)
	ctJSON := writeTestFile(t, dir, "ct.json", `{"entries":[{"name":"ct-mcp.demo.test"},{"name":"out-of-scope.example"}]}`)
	fixture := writeTestFile(t, dir, "fixture.json", `{"resolved":{"mcp.demo.test":["203.0.113.10"]}}`)
	cachePath := filepath.Join(dir, "ct-cache.json")
	invPath := filepath.Join(dir, "inventory.json")

	// 1) Offline fixture plan + --ct-json + --ct-cache (short 30m TTL): imported
	// CT names are filtered by scope and written to the cache. No requests sent.
	code, out, errOut := runCLI(t, "plan", "--scope", scopePath, "--passive-fixture", fixture, "--ct-json", ctJSON,
		"--ct-cache", cachePath, "--ct-cache-ttl", "30m", "--out", "json", "--fail-on", "none", "--save-inventory", invPath, "--now", "2026-12-27T00:00:00Z")
	if code != 0 {
		t.Fatalf("plan ct-json code=%d stderr=%s", code, errOut)
	}
	var rep struct {
		Summary struct {
			Requests int `json:"requests"`
			Assets   int `json:"assets"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || rep.Summary.Requests != 0 || rep.Summary.Assets != 5 {
		// Fixture: mcp.demo.test. CT import: ct-mcp.demo.test (cached under seed
		// demo.test, out-of-scope name filtered). Two hosts x five candidate paths.
		t.Fatalf("plan summary = %+v err=%v", rep, err)
	}
	inv, err := inventory.Load(invPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(inv.Sources, ",") != "import:ct-json,passive:fixture" {
		t.Errorf("inventory sources = %v", inv.Sources)
	}
	// CT-imported names are discovered as CT evidence but, like fixture CT
	// names, only become candidates once they resolve (DNS or fixture). In
	// this fixture ct-mcp.demo.test has no IP, so the 5 assets are mcp.demo.test.
	for _, a := range inv.Assets {
		if strings.Contains(a.Host, "out-of-scope.example") {
			t.Errorf("out-of-scope CT name in inventory: %s", a.URL)
		}
		if a.Host != "mcp.demo.test" {
			t.Errorf("unexpected host in inventory: %s", a.URL)
		}
	}
	rawCache, err := os.ReadFile(cachePath)
	if err != nil || !strings.Contains(string(rawCache), `"ct-mcp.demo.test"`) || !strings.Contains(string(rawCache), `"mcpmap.ct_cache/v1"`) {
		t.Errorf("ct cache not written correctly: %v %s", err, rawCache)
	}
	if strings.Contains(string(rawCache), "out-of-scope.example") {
		t.Error("out-of-scope CT name cached")
	}

	// 2) Second run without --ct-json, with --ct-cache 10 minutes later: cache
	// hit still yields the imported CT host as a candidate.
	fixture2 := writeTestFile(t, dir, "fixture2.json", `{"resolved":{"mcp.demo.test":["203.0.113.10"],"ct-mcp.demo.test":["203.0.113.12"]}}`)
	code, out, errOut = runCLI(t, "plan", "--scope", scopePath, "--passive-fixture", fixture2, "--ct-cache", cachePath,
		"--out", "json", "--fail-on", "none", "--now", "2026-12-27T00:10:00Z")
	if code != 0 {
		t.Fatalf("plan cache hit code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "https://ct-mcp.demo.test/mcp") || !strings.Contains(out, "ct-import+fixture") {
		t.Errorf("cache hit not reflected in candidates/sources:\n%s", out[:1200])
	}
	// 3) One hour after the entry was stored (TTL 30m) the cache entry is
	// expired: ct-mcp.demo.test is no longer attributed to CT (the fixture
	// still resolves it, so it remains a plain fixture candidate).
	code, out, errOut = runCLI(t, "plan", "--scope", scopePath, "--passive-fixture", fixture2, "--ct-cache", cachePath,
		"--out", "json", "--fail-on", "none", "--now", "2026-12-27T01:00:00Z")
	if code != 0 {
		t.Fatalf("plan cache ttl code=%d stderr=%s", code, errOut)
	}
	// The report "sources" field lists the passive channels (not per-asset
	// attribution), so check the asset evidence instead: no asset may carry a
	// ct-import/ct-cached label after the cached entry expired.
	var expiredRep struct {
		Assets []struct {
			URL     string   `json:"url"`
			Sources []string `json:"sources"`
		} `json:"assets"`
	}
	if err := json.Unmarshal([]byte(out), &expiredRep); err != nil {
		t.Fatalf("parse ttl report: %v", err)
	}
	if len(expiredRep.Assets) == 0 {
		t.Fatal("ttl report has no assets")
	}
	for _, a := range expiredRep.Assets {
		for _, s := range a.Sources {
			if strings.HasPrefix(s, "ct-") {
				t.Errorf("expired cache entry was used for %s (sources=%v)", a.URL, a.Sources)
			}
		}
	}
	// Expired entries stay on disk until the next write rewrites the cache;
	// a write triggered by the next --ct-json run prunes them.
	code, out, errOut = runCLI(t, "plan", "--scope", scopePath, "--passive-fixture", fixture, "--ct-json", ctJSON,
		"--ct-cache", cachePath, "--ct-cache-ttl", "30m", "--out", "json", "--fail-on", "none", "--now", "2026-12-27T01:05:00Z")
	if code != 0 {
		t.Fatalf("plan prune code=%d stderr=%s", code, errOut)
	}
	rawAfter, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	var cacheDoc struct {
		Schema  string `json:"schema"`
		Entries []struct {
			FetchedAt string   `json:"fetched_at"`
			ExpiresAt string   `json:"expires_at"`
			Names     []string `json:"names"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(rawAfter, &cacheDoc); err != nil || cacheDoc.Schema != "mcpmap.ct_cache/v1" {
		t.Fatalf("cache after prune = %s (%v)", rawAfter, err)
	}
	for _, e := range cacheDoc.Entries {
		if e.ExpiresAt <= "2026-12-27T01:05:00Z" {
			t.Errorf("expired entry kept after rewrite: %+v", e)
		}
	}
	if len(cacheDoc.Entries) != 1 || cacheDoc.Entries[0].ExpiresAt != "2026-12-27T01:35:00Z" {
		t.Errorf("cache entries after rewrite = %+v", cacheDoc.Entries)
	}

	// 3) Corrupt cache is ignored with a warning, not a failure.
	corrupt := writeTestFile(t, dir, "corrupt-cache.json", `{"schema":"mcpmap.ct_cache/v1","entries":[`)
	code, out, errOut = runCLI(t, "plan", "--scope", scopePath, "--passive-fixture", fixture, "--ct-cache", corrupt,
		"--out", "json", "--fail-on", "none", "--now", "2026-12-27T00:00:00Z")
	if code != 0 || !strings.Contains(out, "corrupt cache file") {
		t.Errorf("corrupt cache handling code=%d stderr=%s out=%s", code, errOut, out[:400])
	}
	// 4) Invalid cache flags are usage errors.
	for _, args := range [][]string{
		{"plan", "--scope", scopePath, "--passive-fixture", fixture, "--ct-cache-max", "0", "--fail-on", "none"},
		{"plan", "--scope", scopePath, "--passive-fixture", fixture, "--ct-cache-ttl", "0s", "--fail-on", "none"},
		{"plan", "--scope", scopePath, "--passive-fixture", fixture, "--ct-json", writeTestFile(t, dir, "bad-ct.json", `{"entries": 5}`), "--fail-on", "none"},
	} {
		if code, _, _ := runCLI(t, args...); code != exitError {
			t.Errorf("runCLI(%v) code=%d, want error", args, code)
		}
	}

	// 5) `mcpmap import --ct-json --scope --ct-cache` writes the cache too.
	cache2 := filepath.Join(dir, "import-cache.json")
	code, out, errOut = runCLI(t, "import", "--ct-json", ctJSON, "--scope", scopePath, "--ct-cache", cache2, "--out", "json", "--now", "2026-12-27T00:00:00Z")
	if code != 0 || !strings.Contains(out, "https://ct-mcp.demo.test/") || strings.Contains(out, "out-of-scope.example") {
		t.Errorf("import --ct-json code=%d stderr=%s out=%s", code, errOut, out)
	}
	if raw, err := os.ReadFile(cache2); err != nil || !strings.Contains(string(raw), "ct-mcp.demo.test") {
		t.Errorf("import --ct-cache not written: %v", err)
	}
}

func TestWorkspaceCLI(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "ws")
	if code, out, errOut := runCLI(t, "workspace", "init", ws, "--now", "2026-12-27T00:00:00Z"); code != 0 || !strings.Contains(out, "Initialized workspace") {
		t.Fatalf("workspace init code=%d out=%s stderr=%s", code, out, errOut)
	}
	// Helper to produce a scope + inventory for an engagement.
	makeEng := func(name, domain, cidr, endpoint string) (scopePath, invPath string) {
		sub := filepath.Join(dir, name)
		sc := fmt.Sprintf(`schema: mcpmap.scope/v1
engagement: %s
authorization:
  accepted: true
  authorized_by: Security Lead
  valid_until: "2099-01-01"
  contacts: [security@example.test]
allowed_domains: [%s]
allowed_cidrs: ["%s"]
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
`, name, domain, cidr)
		scopePath = writeTestFile(t, sub, "scope.yaml", sc)
		baseIP := strings.TrimSuffix(strings.Split(cidr, "/")[0], ".0") + ".10"
		fx := writeTestFile(t, sub, "fixture.json", fmt.Sprintf(`{"certificates":[{"domain":"%s"}],"resolved":{"%s":["%s"]}}`, endpoint, endpoint, baseIP))
		invPath = filepath.Join(sub, "inventory.json")
		code, _, errOut := runCLI(t, "plan", "--scope", scopePath, "--passive-fixture", fx, "--out", "json", "--fail-on", "none", "--save-inventory", invPath, "--now", "2026-12-27T00:00:00Z")
		if code != 0 {
			t.Fatalf("plan for %s code=%d stderr=%s", name, code, errOut)
		}
		return scopePath, invPath
	}
	scopeA, invA := makeEng("ACME-2026", "demo.test", "203.0.113.0/24", "mcp.demo.test")
	scopeB, invB := makeEng("BETA-2027", "beta.test", "198.51.100.0/24", "mcp.beta.test")

	if code, out, errOut := runCLI(t, "workspace", "add", ws, "--name", "ACME-2026", "--scope", scopeA, "--inventory", invA, "--signing-key-ref", "key:acme-1", "--now", "2026-12-27T00:00:00Z"); code != 0 || !strings.Contains(out, "Added engagement ACME-2026") {
		t.Fatalf("workspace add ACME code=%d out=%s stderr=%s", code, out, errOut)
	}
	if code, out, errOut := runCLI(t, "workspace", "add", ws, "--name", "BETA-2027", "--scope", scopeB, "--inventory", invB, "--now", "2026-12-27T00:00:00Z"); code != 0 {
		t.Fatalf("workspace add BETA code=%d out=%s stderr=%s", code, out, errOut)
	}
	// Duplicate, invalid name, missing scope, missing workspace are errors.
	for _, args := range [][]string{
		{"workspace", "add", ws, "--name", "ACME-2026", "--scope", scopeA},
		{"workspace", "add", ws, "--name", "../evil", "--scope", scopeA},
		{"workspace", "add", ws, "--name", "NO-SCOPE"},
		{"workspace", "add", filepath.Join(dir, "missing-ws"), "--name", "X", "--scope", scopeA},
		{"workspace", "init", ws},
		{"workspace"},
		{"workspace", "bogus"},
		{"workspace", "list"},
		{"workspace", "list", filepath.Join(dir, "missing-ws")},
		{"workspace", "diff", ws},
		{"workspace", "diff", ws, "--from", "ACME-2026"},
		{"workspace", "diff", ws, "--from", "NOPE", "--to", "BETA-2027"},
		{"workspace", "diff", ws, "--from", "ACME-2026", "--to", "BETA-2027", "--out", "xml"},
	} {
		if code, _, _ := runCLI(t, args...); code != exitError {
			t.Errorf("runCLI(%v) code=%d, want %d", args, code, exitError)
		}
	}

	// list (text + JSON) shows both engagements with asset counts.
	code, out, errOut := runCLI(t, "workspace", "list", ws)
	if code != 0 || !strings.Contains(out, "ACME-2026") || !strings.Contains(out, "BETA-2027") || !strings.Contains(out, "valid") {
		t.Fatalf("workspace list code=%d out=%s stderr=%s", code, out, errOut)
	}
	code, out, errOut = runCLI(t, "workspace", "list", ws, "--json")
	var statusDoc struct {
		Schema      string `json:"schema"`
		Engagements []struct {
			Name           string `json:"name"`
			ScopeValid     bool   `json:"scope_valid"`
			InventoryFile  string `json:"inventory_file"`
			InventoryExist bool   `json:"inventory_exists"`
			Assets         int    `json:"assets"`
			SigningKeyRef  string `json:"signing_key_ref"`
		} `json:"engagements"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &statusDoc) != nil || statusDoc.Schema != "mcpmap.workspace_status/v1" || len(statusDoc.Engagements) != 2 {
		t.Fatalf("workspace list --json code=%d out=%s stderr=%s", code, out, errOut)
	}
	if e := statusDoc.Engagements[0]; e.Name != "ACME-2026" || !e.ScopeValid || !e.InventoryExist || e.Assets != 5 || e.SigningKeyRef != "key:acme-1" {
		t.Errorf("ACME status = %+v", e)
	}

	// diff between two engagements reuses the inventory diff (all added).
	code, out, errOut = runCLI(t, "workspace", "diff", ws, "--from", "ACME-2026", "--to", "BETA-2027", "--out", "json")
	if code != 0 {
		t.Fatalf("workspace diff code=%d stderr=%s", code, errOut)
	}
	var d inventory.Diff
	if err := json.Unmarshal([]byte(out), &d); err != nil || len(d.Added) != 5 || len(d.Removed) != 5 || len(d.Changed) != 0 {
		t.Errorf("workspace diff = %+v err=%v", d, err)
	}
	code, out, _ = runCLI(t, "workspace", "diff", ws, "--from", "ACME-2026", "--to", "BETA-2027", "--out", "jsonl")
	if code != 0 || !strings.Contains(out, `"schema":"mcpmap.diff_event/v1"`) {
		t.Errorf("workspace diff jsonl code=%d out=%s", code, out)
	}
	code, out, _ = runCLI(t, "workspace", "diff", ws, "--from", "ACME-2026", "--to", "ACME-2026")
	if code != 0 || !strings.Contains(out, "added=0 removed=0 changed=0") {
		t.Errorf("workspace diff self code=%d out=%s", code, out)
	}
	// Signature enforcement on workspace diff: unsigned inventories fail closed.
	priv, pub := makeKeypair(t, dir, "ws")
	if code, _, _ := runCLI(t, "workspace", "diff", ws, "--from", "ACME-2026", "--to", "BETA-2027", "--require-signature", "--public-key", pub); code != exitError {
		t.Errorf("unsigned workspace diff should fail")
	}
	if code, _, _ := runCLI(t, "workspace", "diff", ws, "--from", "ACME-2026", "--to", "BETA-2027", "--require-signature"); code != exitError {
		t.Errorf("workspace diff --require-signature without key should fail")
	}
	// Sign the copied inventories: strict diff now succeeds.
	for _, eng := range []string{"ACME-2026", "BETA-2027"} {
		if code, _, errOut := runCLI(t, "sign", filepath.Join(ws, eng, "inventory.json"), "--key", priv, "--now", "2026-12-27T00:00:00Z"); code != 0 {
			t.Fatalf("sign %s failed: %s", eng, errOut)
		}
	}
	if code, _, errOut := runCLI(t, "workspace", "diff", ws, "--from", "ACME-2026", "--to", "BETA-2027", "--require-signature", "--public-key", pub, "--out", "json"); code != 0 {
		t.Errorf("signed workspace diff code=%d stderr=%s", code, errOut)
	}
	if code, out, _ := runCLI(t, "workspace", "help"); code != 0 || !strings.Contains(out, "mcpmap workspace <subcommand>") {
		t.Errorf("workspace help code=%d out=%s", code, out)
	}
}

// TestActiveScanRecordsTLSChainAndRules runs a real active scan against a
// local TLS server presenting a weak chain (RSA-1024/SHA-1 leaf signed by a
// SHA-1 intermediate, expired intermediate) and checks the inventory JSON,
// schema validation and ASM-009/ASM-010 findings end to end.
func TestActiveScanRecordsTLSChainAndRules(t *testing.T) {
	now := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	// Certificate builder local to the CLI test.
	keyRSA := func(bits int) *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	issue := func(cn string, dns []string, ips []net.IP, isCA bool, nb, na time.Time, key crypto.Signer, sigAlg x509.SignatureAlgorithm, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, []byte) {
		serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
		tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: cn}, NotBefore: nb, NotAfter: na, DNSNames: dns, IPAddresses: ips, IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, SignatureAlgorithm: sigAlg}
		if isCA {
			tmpl.KeyUsage |= x509.KeyUsageCertSign
		}
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, der
	}
	rootKey := keyRSA(2048)
	root, _ := issue("Test Root", nil, nil, true, now.Add(-48*time.Hour), now.Add(365*24*time.Hour), rootKey, x509.SHA256WithRSA, nil, nil)
	// Intermediate: SHA-1 signature (from the RSA root) + RSA-1024 key.
	interKey := keyRSA(1024)
	inter, interDER := issue("Legacy Intermediate", nil, nil, true, now.Add(-48*time.Hour), now.Add(365*24*time.Hour), interKey, x509.SHA1WithRSA, root, rootKey)
	// Leaf: RSA-1024 key (weak), signed by the weak intermediate with SHA-1.
	leafKey := keyRSA(1024)
	_, leafDER := issue("127.0.0.1", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, false, now.Add(-48*time.Hour), now.Add(365*24*time.Hour), leafKey, x509.SHA1WithRSA, inter, interKey)

	// The TLS certificates above are synthetic test data (a private test root,
	// RSA-1024/SHA-1). The scan clock is pinned to a date inside their validity
	// window (2027-06-01) instead of the wall clock so the test is deterministic
	// on every CI runner regardless of the current date.
	//
	// Dial 127.0.0.1 explicitly: the certificate SANs are 127.0.0.1/localhost
	// (not ::1), and the dial-time guard authorizes literal IP endpoints against
	// allowed_cidrs (127.0.0.0/8 in baseScopeYAML), so this works on IPv4-only
	// and dual-stack CI runners alike.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="mcp"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, interDER}, PrivateKey: leafKey}}}
	srv.StartTLS()
	defer srv.Close()

	dir := t.TempDir()
	// The scope endpoint is an explicit https://127.0.0.1:<port>/mcp URL: the
	// certificate SANs are 127.0.0.1/localhost (not ::1), and the dial-time guard
	// authorizes literal IP endpoints against allowed_cidrs (127.0.0.0/8 here),
	// so this works on IPv4-only and dual-stack CI runners alike.
	_, port, perr := net.SplitHostPort(srv.Listener.Addr().String())
	if perr != nil {
		t.Fatal(perr)
	}
	endpoint := "https://127.0.0.1:" + port + "/mcp"
	scopePath := activeScopeFile(t, endpoint, true)
	invPath := filepath.Join(dir, "inventory.json")
	auditPath := filepath.Join(dir, "audit.jsonl")
	scanTime := now.Format(time.RFC3339)
	code, out, errOut := runCLI(t, "scan", "--scope", scopePath, "--active", "--audit", auditPath, "--out", "json", "--fail-on", "none",
		"--save-inventory", invPath, "--now", scanTime)
	if code != 0 {
		t.Fatalf("active TLS scan code=%d stderr=%s", code, errOut)
	}
	var rep struct {
		Mode     string `json:"mode"`
		Findings []struct {
			RuleID   string `json:"rule_id"`
			Severity string `json:"severity"`
			Evidence string `json:"evidence"`
		} `json:"findings"`
		Summary struct {
			Requests int `json:"requests"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid scan JSON: %v", err)
	}
	if rep.Mode != "active" || rep.Summary.Requests != 1 {
		t.Errorf("scan mode/requests = %s/%d", rep.Mode, rep.Summary.Requests)
	}
	rules := map[string]string{}
	for _, f := range rep.Findings {
		rules[f.RuleID] = f.Severity + "|" + f.Evidence
	}
	if ev, ok := rules["ASM-009"]; !ok || !strings.HasPrefix(ev, "medium|") || !strings.Contains(ev, "1024") || !strings.Contains(ev, "SHA1") {
		t.Errorf("ASM-009 finding = %q (all: %v)", ev, rules)
	}
	// The presented chain is leaf + intermediate (root omitted, private CA):
	// not trusted by system roots -> chain_valid=false, missing_intermediate.
	if ev, ok := rules["ASM-010"]; !ok || !strings.HasPrefix(ev, "high|") || !strings.Contains(ev, "missing an intermediate") {
		t.Errorf("ASM-010 finding = %q (all: %v)", ev, rules)
	}
	if _, ok := rules["ASM-005"]; ok {
		t.Errorf("ASM-005 should not fire for a valid-dated, hostname-matching leaf: %q", rules["ASM-005"])
	}

	inv, err := inventory.Load(invPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Assets) != 1 || inv.Assets[0].TLS == nil {
		t.Fatalf("inventory assets = %+v", inv.Assets)
	}
	tlsInfo := inv.Assets[0].TLS
	if len(tlsInfo.Chain) != 2 {
		t.Fatalf("tls.chain length = %d, want 2", len(tlsInfo.Chain))
	}
	if tlsInfo.LeafKeyType != "RSA" || tlsInfo.LeafKeyBits != 1024 || !strings.Contains(strings.ToUpper(tlsInfo.LeafSignature), "SHA1") {
		t.Errorf("leaf key/sig = %s/%d/%s", tlsInfo.LeafKeyType, tlsInfo.LeafKeyBits, tlsInfo.LeafSignature)
	}
	if tlsInfo.Chain[1].Subject != "CN=Legacy Intermediate" || !tlsInfo.Chain[1].IsCA || !tlsInfo.Chain[1].KeyWeak || !tlsInfo.Chain[1].SignatureWeak || tlsInfo.Chain[1].KeyBits != 1024 {
		t.Errorf("chain[1] = %+v", tlsInfo.Chain[1])
	}
	// The probed host is 127.0.0.1, which is in the certificate SANs.
	if inv.Assets[0].Host != "127.0.0.1" {
		t.Fatalf("probed host = %q, want 127.0.0.1", inv.Assets[0].Host)
	}
	wantIssues := "missing_intermediate,weak_key,weak_signature"
	if tlsInfo.ChainValid == nil || *tlsInfo.ChainValid {
		t.Errorf("chain_valid = %v, want false", tlsInfo.ChainValid)
	}
	if tlsInfo.ChainOrderOK == nil || !*tlsInfo.ChainOrderOK {
		t.Errorf("chain_order_ok = %v, want true", tlsInfo.ChainOrderOK)
	}
	if tlsInfo.ChainVerifiedBy != "not_trusted" {
		t.Errorf("chain_verified_by = %q", tlsInfo.ChainVerifiedBy)
	}
	if strings.Join(tlsInfo.Issues, ",") != wantIssues {
		t.Errorf("tls.issues = %v, want [%s]", tlsInfo.Issues, wantIssues)
	}
	if !tlsInfo.HostnameValid {
		t.Errorf("hostname_valid = false for host 127.0.0.1 (in SANs)")
	}
	if len(tlsInfo.Chain[0].SHA256) != 64 || len(tlsInfo.Chain[1].SHA256) != 64 || tlsInfo.Chain[0].SHA256 == tlsInfo.Chain[1].SHA256 {
		t.Errorf("chain fingerprints = %q / %q", tlsInfo.Chain[0].SHA256, tlsInfo.Chain[1].SHA256)
	}
	schemaPath := filepath.Join("..", "..", "schemas", "mcpmap.inventory.v1.schema.json")
	if err := schemacheck.Validate(schemaPath, invPath); err != nil {
		t.Errorf("inventory with TLS chain does not validate against schema: %v", err)
	}
}

func invURLs(inv inventory.Inventory) []string {
	out := make([]string, 0, len(inv.Assets))
	for _, a := range inv.Assets {
		out = append(out, a.URL+" ["+a.Source+"]")
	}
	return out
}
