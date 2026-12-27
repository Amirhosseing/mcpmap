package workspace

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Amirhosseing/mcpmap/internal/inventory"
	"github.com/Amirhosseing/mcpmap/internal/probe"
)

const validScope = `schema: mcpmap.scope/v1
engagement: ACME-2026
authorization:
  accepted: true
  authorized_by: Test Lead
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

func writeFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func sampleInventory(t *testing.T, path string, urls ...string) {
	t.Helper()
	var assets []inventory.Asset
	for _, u := range urls {
		host := strings.Split(strings.TrimPrefix(u, "https://"), "/")[0]
		assets = append(assets, inventory.Asset{ID: inventory.AssetID(u), URL: u, Host: host, Scheme: "https", Port: 443, Path: "/mcp", Kind: inventory.KindMCP, State: inventory.StateCandidate})
	}
	if err := inventory.Save(inventory.Inventory{Schema: inventory.Schema, GeneratedAt: "2026-12-27T00:00:00Z", Engagement: "ACME-2026", Assets: assets}, path); err != nil {
		t.Fatal(err)
	}
}

func TestWorkspaceInitOpenAndRefusals(t *testing.T) {
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	dir := filepath.Join(t.TempDir(), "ws")
	w, err := Init(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	if w.Dir() != dir || len(w.Engagements) != 0 {
		t.Fatalf("workspace = %+v", w)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "workspace.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil || doc["schema"] != Schema {
		t.Fatalf("index = %s (%v)", raw, err)
	}
	// Re-init on an existing workspace is refused.
	if _, err := Init(dir, now); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("re-init err = %v", err)
	}
	// Non-empty non-workspace directory is refused and left untouched.
	other := t.TempDir()
	writeFile(t, filepath.Join(other, "notes.txt"), "keep me")
	if _, err := Init(other, now); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Errorf("non-empty dir err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(other, "notes.txt")); err != nil {
		t.Error("existing file removed")
	}
	// Opening a directory without an index fails clearly.
	if _, err := Open(t.TempDir()); err == nil || !strings.Contains(err.Error(), "no workspace found") {
		t.Errorf("open missing err = %v", err)
	}
	// A corrupt or wrong-schema index is rejected.
	bad := t.TempDir()
	writeFile(t, filepath.Join(bad, "workspace.json"), `{"schema":"other/v1","engagements":[]}`)
	if _, err := Open(bad); err == nil {
		t.Error("wrong-schema workspace accepted")
	}
	writeFile(t, filepath.Join(bad, "workspace.json"), `{"schema":"mcpmap.workspace/v1","engagements":[{"name":"A","added_at":"x"},{"name":"a","added_at":"y"}]}`)
	if _, err := Open(bad); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate engagement err = %v", err)
	}
	writeFile(t, filepath.Join(bad, "workspace.json"), `{"schema":"mcpmap.workspace/v1","engagements":[{"name":"../evil","added_at":"x"}]}`)
	if _, err := Open(bad); err == nil {
		t.Error("path traversal engagement name accepted")
	}
}

func TestWorkspaceAddListAndStatus(t *testing.T) {
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	dir := filepath.Join(t.TempDir(), "ws")
	if _, err := Init(dir, now); err != nil {
		t.Fatal(err)
	}
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	src := t.TempDir()
	scopePath := writeFile(t, filepath.Join(src, "scope.yaml"), validScope)
	invPath := filepath.Join(src, "inventory.json")
	sampleInventory(t, invPath, "https://mcp.demo.test/mcp", "https://agent.demo.test/mcp")
	auditPath := filepath.Join(src, "audit.jsonl")
	a, err := probe.OpenAudit(auditPath, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	a.Log(probe.AuditEntry{Action: "scan_start", Note: "engagement=ACME-2026"})
	a.Log(probe.AuditEntry{Action: "scan_complete", Note: "assets=2 requests=0 skipped=0"})
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}

	eng, err := w.Add(AddOptions{Name: "ACME-2026", ScopePath: scopePath, InventoryPath: invPath, AuditPath: auditPath, SigningKeyRef: "acme-signing-key-id", Notes: "synthetic"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if eng.ScopeFile != "ACME-2026/scope.yaml" || eng.InventoryFile != "ACME-2026/inventory.json" || eng.AuditLogFile != "ACME-2026/audit.jsonl" || eng.SigningKeyRef != "acme-signing-key-id" {
		t.Errorf("engagement = %+v", eng)
	}
	for _, rel := range []string{"ACME-2026/scope.yaml", "ACME-2026/inventory.json", "ACME-2026/audit.jsonl"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
			t.Errorf("copied file %s missing: %v", rel, err)
		}
	}
	// Duplicate names (case-insensitive) are refused; the existing dir is untouched.
	if _, err := w.Add(AddOptions{Name: "acme-2026", ScopePath: scopePath}, now); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("duplicate add err = %v", err)
	}
	// Invalid names and missing scope are refused.
	for _, badName := range []string{"", "../x", "a/b", ".hidden", "has space", strings.Repeat("a", 65)} {
		if _, err := w.Add(AddOptions{Name: badName, ScopePath: scopePath}, now); err == nil {
			t.Errorf("bad engagement name %q accepted", badName)
		}
	}
	if _, err := w.Add(AddOptions{Name: "NO-SCOPE"}, now); err == nil || !strings.Contains(err.Error(), "--scope") {
		t.Errorf("missing scope err = %v", err)
	}
	if _, err := w.Add(AddOptions{Name: "BAD-SCOPE", ScopePath: filepath.Join(src, "missing.yaml")}, now); err == nil {
		t.Errorf("missing scope file accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "BAD-SCOPE")); !os.IsNotExist(err) {
		t.Error("failed add left an engagement directory behind")
	}

	// Second engagement: scope with active_probing false and no inventory/audit.
	scope2 := strings.Replace(validScope, "engagement: ACME-2026", "engagement: BETA-2027", 1)
	scope2 = strings.Replace(scope2, "allowed_domains: [demo.test]", "allowed_domains: [beta.test]", 1)
	scope2 = strings.Replace(scope2, "allowed_cidrs: [\"203.0.113.0/24\"]", "allowed_cidrs: [\"198.51.100.0/24\"]", 1)
	scope2Path := writeFile(t, filepath.Join(src, "beta-scope.yaml"), scope2)
	if _, err := w.Add(AddOptions{Name: "BETA-2027", ScopePath: scope2Path, InventoryPath: filepath.Join(src, "no-such-inventory.json")}, now); err != nil {
		t.Fatalf("add beta: %v", err)
	}
	// Third engagement: an unauthorized scope is stored but reported invalid.
	badScopePath := writeFile(t, filepath.Join(src, "unauth.yaml"), strings.Replace(validScope, "accepted: true", "accepted: false", 1))
	if _, err := w.Add(AddOptions{Name: "UNAUTH", ScopePath: badScopePath}, now); err != nil {
		t.Fatalf("add unauth: %v", err)
	}

	// Reopen from disk and compute statuses.
	w2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(w2.Engagements) != 3 {
		t.Fatalf("engagements = %d, want 3", len(w2.Engagements))
	}
	if w2.Engagements[0].Name != "ACME-2026" || w2.Engagements[1].Name != "BETA-2027" || w2.Engagements[2].Name != "UNAUTH" {
		t.Errorf("engagements not sorted: %+v", w2.Engagements)
	}
	statuses := w2.Statuses()
	byName := map[string]Status{}
	for _, st := range statuses {
		byName[st.Name] = st
	}
	acme := byName["ACME-2026"]
	if !acme.ScopeValid || acme.ActiveProbing || acme.Assets != 2 || acme.Reachable != 0 || !acme.InventoryExists || acme.GeneratedAt != "2026-12-27T00:00:00Z" {
		t.Errorf("acme status = %+v", acme)
	}
	if acme.AuditEntries != 2 || !acme.AuditValid || acme.AuditHead == "" || acme.EngagementLabel != "ACME-2026" {
		t.Errorf("acme audit status = %+v", acme)
	}
	beta := byName["BETA-2027"]
	if !beta.ScopeValid || beta.Assets != 0 || beta.InventoryExists || beta.AuditEntries != 0 {
		t.Errorf("beta status = %+v", beta)
	}
	unauth := byName["UNAUTH"]
	if unauth.ScopeValid || !strings.Contains(unauth.ScopeError, "authorization.accepted") {
		t.Errorf("unauth status = %+v", unauth)
	}

	// A tampered audit log is reported as broken, never silently accepted.
	auditFile := filepath.Join(dir, "ACME-2026", "audit.jsonl")
	data, _ := os.ReadFile(auditFile)
	tampered := strings.Replace(string(data), "scan_start", "scan_stopped", 1)
	if err := os.WriteFile(auditFile, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	if st := w2.statusOf(w2.Engagements[0]); st.AuditValid || len(st.Warnings) == 0 {
		t.Errorf("tampered audit status = %+v", st)
	}
}

func TestWorkspaceConfinementAndInventoryPaths(t *testing.T) {
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	dir := filepath.Join(t.TempDir(), "ws")
	if _, err := Init(dir, now); err != nil {
		t.Fatal(err)
	}
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Resolve("../outside.yaml"); err == nil {
		t.Error("Resolve allowed path traversal")
	}
	if _, err := w.Resolve(filepath.Join(filepath.Dir(dir), "outside.yaml")); err == nil {
		t.Error("Resolve allowed absolute path outside workspace")
	}
	if p, err := w.Resolve("ACME/scope.yaml"); err != nil || !strings.HasSuffix(filepath.ToSlash(p), "ACME/scope.yaml") {
		t.Errorf("Resolve inside = %q, %v", p, err)
	}
	if p, err := w.Resolve(""); err != nil || p != "" {
		t.Errorf("Resolve empty = %q, %v", p, err)
	}
	// A tampered index pointing outside the workspace is refused.
	w.Engagements = []Engagement{{Name: "ESCAPE", ScopeFile: "../outside.yaml", AddedAt: now.Format(time.RFC3339)}}
	st := w.statusOf(w.Engagements[0])
	if st.ScopeValid || !strings.Contains(st.ScopeError, "escapes") {
		t.Errorf("escaping scope status = %+v", st)
	}
	if _, err := w.EngagementInventoryPath(w.Engagements[0]); err == nil {
		t.Error("missing inventory should error")
	}

	// Conventional <name>/inventory.json is picked up when the index omits it.
	conv := filepath.Join(dir, "LEGACY", "inventory.json")
	sampleInventory(t, conv, "https://mcp.demo.test/mcp")
	w.Engagements = []Engagement{{Name: "LEGACY", ScopeFile: "LEGACY/scope.yaml", AddedAt: now.Format(time.RFC3339)}}
	if p, err := w.EngagementInventoryPath(w.Engagements[0]); err != nil || p != conv {
		t.Errorf("conventional inventory = %q, %v", p, err)
	}
	// A symlink inside the workspace pointing outside is refused when present.
	outside := writeFile(t, filepath.Join(t.TempDir(), "secret.yaml"), validScope)
	link := filepath.Join(dir, "LINK", "scope.yaml")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, link); err == nil {
		w.Engagements = []Engagement{{Name: "LINK", ScopeFile: "LINK/scope.yaml", AddedAt: now.Format(time.RFC3339)}}
		st := w.statusOf(w.Engagements[0])
		if st.ScopeValid || !strings.Contains(st.ScopeError, "escapes") {
			t.Errorf("symlink escape status = %+v", st)
		}
		// A symlinked workspace root itself must still resolve its own files.
		rootLink := filepath.Join(t.TempDir(), "ws-link")
		if err := os.Symlink(dir, rootLink); err == nil {
			wl, lerr := Open(rootLink)
			if lerr != nil {
				t.Fatalf("open via symlinked root: %v", lerr)
			}
			if _, rerr := wl.Resolve("ACME/scope.yaml"); rerr != nil {
				t.Errorf("Resolve under symlinked workspace root: %v", rerr)
			}
			if _, rerr := wl.Resolve("../outside.yaml"); rerr == nil {
				t.Error("Resolve under symlinked root allowed traversal")
			}
		}
	}
	// Existing and non-existing paths inside the workspace resolve cleanly, and
	// an existing directory symlink that points outside is refused.
	writeFile(t, filepath.Join(dir, "ACME", "scope.yaml"), validScope)
	if _, err := w.Resolve("ACME/scope.yaml"); err != nil {
		t.Errorf("Resolve existing inside file: %v", err)
	}
	if _, err := w.Resolve("NEWENG/deep/scope.yaml"); err != nil {
		t.Errorf("Resolve non-existing inside path: %v", err)
	}
}
