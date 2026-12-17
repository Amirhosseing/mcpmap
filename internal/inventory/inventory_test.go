package inventory

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func ptrBool(v bool) *bool { return &v }

func sampleInventory() Inventory {
	return Inventory{Schema: Schema, GeneratedAt: "2026-12-17T00:00:00Z", Engagement: "TEST", Assets: []Asset{
		{ID: AssetID("https://a.example.test/mcp"), URL: "https://a.example.test/mcp", Host: "a.example.test", Scheme: "https", Port: 443, Path: "/mcp", Kind: KindMCP, State: StateReachable,
			MCP: &MCPInfo{ServerName: "a", Tools: []Tool{{Name: "search", ReadOnlyHint: ptrBool(true)}, {Name: "run_shell"}}, Unauthenticated: true}},
		{ID: AssetID("https://b.example.test/.well-known/agent-card.json"), URL: "https://b.example.test/.well-known/agent-card.json", Host: "b.example.test", Scheme: "https", Port: 443, Path: "/.well-known/agent-card.json", Kind: KindA2A, State: StateReachable,
			A2A: &A2AInfo{Name: "b", Skills: []string{"one", "two"}}},
	}}
}

func TestSaveLoadAndDeterminism(t *testing.T) {
	inv := sampleInventory()
	inv.Assets = append(inv.Assets, inv.Assets[0]) // duplicate should be removed
	b1, err := Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := Marshal(sampleInventory())
	if string(b1) != string(b2) {
		t.Fatal("inventory serialization not deterministic")
	}
	p := filepath.Join(t.TempDir(), "inv.json")
	if err := Save(sampleInventory(), p); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(p)
	if err != nil || len(loaded.Assets) != 2 || loaded.Assets[0].URL != "https://a.example.test/mcp" {
		t.Fatalf("Load = %+v, %v", loaded, err)
	}
	if loaded.Assets[0].MCP.ServerName != "a" || len(loaded.Assets[0].MCP.Tools) != 2 {
		t.Errorf("nested MCP data not preserved")
	}
	// Unknown field rejection.
	raw, _ := os.ReadFile(p)
	bad := strings.Replace(string(raw), `"schema": "mcpmap.inventory/v1"`, `"schema": "mcpmap.inventory/v1", "bogus": true`, 1)
	if err := os.WriteFile(p, []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Error("expected strict load error")
	}
}

func TestDiffAddedRemovedChanged(t *testing.T) {
	oldInv := sampleInventory()
	newInv := sampleInventory()
	// Change MCP tools/auth; remove B; add C.
	newInv.Assets[0].MCP.Tools = append(newInv.Assets[0].MCP.Tools, Tool{Name: "write_file"})
	newInv.Assets[0].MCP.Unauthenticated = false
	newInv.Assets[0].MCP.AuthRequired = true
	newInv.Assets = newInv.Assets[:1]
	c := Asset{URL: "https://c.example.test/.well-known/agent-card.json", Host: "c.example.test", Scheme: "https", Port: 443, Path: "/.well-known/agent-card.json", Kind: KindA2A, State: StateReachable, A2A: &A2AInfo{Name: "c", Skills: []string{"x"}}}
	c.ID = AssetID(c.URL)
	newInv.Assets = append(newInv.Assets, c)
	d := DiffInventories(oldInv, newInv)
	a, r, ch := d.Summary()
	if a != 1 || r != 1 || ch != 1 {
		t.Fatalf("diff summary = %d/%d/%d, want 1/1/1: %+v", a, r, ch, d)
	}
	if d.Added[0].URL != c.URL || d.Removed[0].URL != newInv.Assets[0].URL && d.Removed[0].URL != oldInv.Assets[1].URL {
		t.Errorf("added/removed wrong: %+v / %+v", d.Added, d.Removed)
	}
	joined := strings.Join(d.Changed[0].Changes, "; ")
	for _, want := range []string{"tools_added: write_file", "auth_required: false -> true", "unauthenticated: true -> false"} {
		if !strings.Contains(joined, want) {
			t.Errorf("changes %q missing %q", joined, want)
		}
	}
	if !HasToolOrAuthChange(d.Changed[0]) {
		t.Error("HasToolOrAuthChange should be true")
	}
	// No diff for identical inventories.
	d2 := DiffInventories(oldInv, oldInv)
	if a2, r2, c2 := d2.Summary(); a2+r2+c2 != 0 {
		t.Errorf("identical diff = %d/%d/%d", a2, r2, c2)
	}
}

func TestA2ADiffAndKindChange(t *testing.T) {
	oldInv := sampleInventory()
	newInv := sampleInventory()
	newInv.Assets[1].A2A.Skills = []string{"one", "three"}
	newInv.Assets[1].A2A.SecuritySchemes = []string{"bearerAuth"}
	d := DiffInventories(oldInv, newInv)
	if len(d.Changed) != 1 {
		t.Fatalf("changed = %+v", d.Changed)
	}
	joined := strings.Join(d.Changed[0].Changes, "; ")
	if !strings.Contains(joined, "skills_added: three") || !strings.Contains(joined, "skills_removed: two") || !strings.Contains(joined, "security_schemes: 0 -> 1") {
		t.Errorf("A2A diff changes = %q", joined)
	}
	if !HasToolOrAuthChange(d.Changed[0]) {
		t.Error("A2A skills change should count as tool/auth change")
	}
}

func TestNormalizeHeadersAndIPs(t *testing.T) {
	a := Asset{URL: "https://x.test/mcp", Host: "x.test", Scheme: "https", Port: 443, Path: "/mcp", Kind: KindUnknown, State: StateCandidate, IPs: []string{"b", "a", "a", " "}, Headers: map[string]string{"Server": "x", "Empty": ""}}
	inv := Inventory{Assets: []Asset{a}}
	inv.Normalize()
	if !reflect.DeepEqual(inv.Assets[0].IPs, []string{"a", "b"}) {
		t.Errorf("IPs = %v", inv.Assets[0].IPs)
	}
	if _, ok := inv.Assets[0].Headers["Empty"]; ok || len(inv.Assets[0].Headers) != 1 {
		t.Errorf("headers = %v", inv.Assets[0].Headers)
	}
	if inv.Assets[0].ID == "" || inv.Schema != Schema {
		t.Error("normalize did not fill schema/id")
	}
}
