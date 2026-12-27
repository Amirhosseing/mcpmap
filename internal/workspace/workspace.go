// Package workspace manages a local multi-engagement workspace directory: a
// small index of named engagements, each pointing at its own authorization
// scope, inventory, audit log and optional signing key reference. Every file
// stays in the engagement's own directory; the workspace never merges scopes
// or inventories across engagements and never sends network traffic.
package workspace

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Schema identifies the workspace index document.
const Schema = "mcpmap.workspace/v1"

// Engagement name rules: 1-64 chars of [A-Za-z0-9._-], not starting with a dot.
const maxNameLen = 64

// Workspace is the on-disk index at <dir>/workspace.json.
type Workspace struct {
	Schema      string       `json:"schema"`
	CreatedAt   string       `json:"created_at"`
	Engagements []Engagement `json:"engagements"`

	dir string
}

// Engagement is one named engagement inside a workspace. Paths are relative to
// the workspace directory and confined to it.
type Engagement struct {
	Name          string `json:"name"`
	ScopeFile     string `json:"scope_file,omitempty"`
	InventoryFile string `json:"inventory_file,omitempty"`
	AuditLogFile  string `json:"audit_log_file,omitempty"`
	SigningKeyRef string `json:"signing_key_ref,omitempty"`
	AddedAt       string `json:"added_at"`
	Notes         string `json:"notes,omitempty"`
}

// Status is a read-only summary of one engagement.
type Status struct {
	Engagement
	ScopeValid      bool     `json:"scope_valid"`
	ScopeError      string   `json:"scope_error,omitempty"`
	ActiveProbing   bool     `json:"active_probing"`
	EngagementLabel string   `json:"engagement_label,omitempty"`
	InventoryExists bool     `json:"inventory_exists"`
	Assets          int      `json:"assets"`
	Reachable       int      `json:"reachable"`
	GeneratedAt     string   `json:"inventory_generated_at,omitempty"`
	AuditEntries    int      `json:"audit_entries,omitempty"`
	AuditValid      bool     `json:"audit_valid,omitempty"`
	AuditHead       string   `json:"audit_head,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
}

// ValidateName checks an engagement name.
func ValidateName(name string) error {
	if name == "" {
		return errors.New("engagement name is required")
	}
	if len(name) > maxNameLen {
		return fmt.Errorf("engagement name is too long (max %d characters)", maxNameLen)
	}
	if name == "." || name == ".." || strings.HasPrefix(name, ".") {
		return fmt.Errorf("invalid engagement name %q", name)
	}
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			continue
		}
		return fmt.Errorf("invalid engagement name %q (allowed: letters, digits, '.', '-', '_')", name)
	}
	return nil
}

// Init creates a workspace directory with an empty index. It fails if the
// directory exists and is not empty, or already contains a workspace.
func Init(dir string, now time.Time) (*Workspace, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("workspace directory is required")
	}
	if entries, err := os.ReadDir(dir); err == nil {
		if len(entries) > 0 {
			if _, statErr := os.Stat(filepath.Join(dir, "workspace.json")); statErr == nil {
				return nil, fmt.Errorf("workspace already exists at %s", dir)
			}
			return nil, fmt.Errorf("directory %s is not empty; refusing to initialize a workspace in it", dir)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	w := &Workspace{Schema: Schema, CreatedAt: now.UTC().Format(time.RFC3339), Engagements: []Engagement{}, dir: dir}
	if err := w.Save(); err != nil {
		return nil, err
	}
	return w, nil
}

// Open loads an existing workspace index from dir.
func Open(dir string) (*Workspace, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("workspace directory is required")
	}
	indexPath := filepath.Join(dir, "workspace.json")
	data, err := os.ReadFile(indexPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("no workspace found at %s (run `mcpmap workspace init %s` first)", dir, dir)
		}
		return nil, err
	}
	var w Workspace
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		return nil, fmt.Errorf("parse workspace index %s: %w", indexPath, err)
	}
	if w.Schema != Schema {
		return nil, fmt.Errorf("unsupported workspace schema %q (want %q)", w.Schema, Schema)
	}
	seen := map[string]bool{}
	for _, e := range w.Engagements {
		if err := ValidateName(e.Name); err != nil {
			return nil, fmt.Errorf("workspace index %s: %w", indexPath, err)
		}
		key := strings.ToLower(e.Name)
		if seen[key] {
			return nil, fmt.Errorf("workspace index %s: duplicate engagement %q", indexPath, e.Name)
		}
		seen[key] = true
	}
	w.dir = dir
	return &w, nil
}

// Dir returns the workspace directory.
func (w *Workspace) Dir() string { return w.dir }

// Save writes the index atomically.
func (w *Workspace) Save() error {
	sort.SliceStable(w.Engagements, func(i, j int) bool { return w.Engagements[i].Name < w.Engagements[j].Name })
	if w.Engagements == nil {
		w.Engagements = []Engagement{}
	}
	b, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := filepath.Join(w.dir, "workspace.json.tmp")
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(w.dir, "workspace.json")); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// Find returns the engagement with the given name (case-insensitive).
func (w *Workspace) Find(name string) (*Engagement, error) {
	for i := range w.Engagements {
		if strings.EqualFold(w.Engagements[i].Name, name) {
			return &w.Engagements[i], nil
		}
	}
	return nil, fmt.Errorf("engagement %q not found in workspace %s", name, w.dir)
}

// resolveForCompare resolves symlinks in the deepest existing ancestor of an
// absolute path and re-appends the non-existing path components one by one, so
// a file that does not exist yet (for example <ws>/<name>/scope.yaml before
// `add`) compares equal to a workspace root that lives below a symlinked or
// short-named directory (macOS /var → /private/var, Windows 8.3 names).
func resolveForCompare(abs string) string {
	cur := filepath.Clean(abs)
	var missing []string
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(missing) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, missing[i])
			}
			return resolved
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(abs)
		}
		missing = append(missing, filepath.Base(cur))
		cur = parent
	}
}

// confine resolves path (absolute or relative to base) and ensures it stays
// inside root. Symlinks are resolved for the deepest existing ancestor. The
// root itself is resolved as well, so a workspace below a symlinked directory
// (for example macOS /var → /private/var) is not mistaken for an escape.
func confine(root, base, p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", nil
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(base, p)
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	checkRoot := resolveForCompare(absRoot)
	check := resolveForCompare(abs)
	rel, err := filepath.Rel(checkRoot, check)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("path %q escapes the workspace directory", p)
	}
	return abs, nil
}

// relToWorkspace returns p relative to the workspace root when inside it.
func (w *Workspace) relToWorkspace(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", nil
	}
	absRoot, err := filepath.Abs(w.dir)
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(resolveForCompare(absRoot), resolveForCompare(abs))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("path %q is outside workspace %s (copy the file into the workspace first)", p, w.dir)
	}
	return filepath.ToSlash(rel), nil
}

// AddOptions supplies files for a new engagement. ScopePath is required and is
// copied into <workspace>/<name>/scope.yaml. Inventory and audit paths are
// copied into the engagement directory when they exist. SigningKeyRef is a
// reference only (path or key ID); the key material is never copied.
type AddOptions struct {
	Name          string
	ScopePath     string
	InventoryPath string
	AuditPath     string
	SigningKeyRef string
	Notes         string
}

// Add registers a new engagement and copies its scope (and optional inventory
// and audit log) into <workspace>/<name>/.
func (w *Workspace) Add(opts AddOptions, now time.Time) (*Engagement, error) {
	if err := ValidateName(opts.Name); err != nil {
		return nil, err
	}
	for _, e := range w.Engagements {
		if strings.EqualFold(e.Name, opts.Name) {
			return nil, fmt.Errorf("engagement %q already exists in workspace %s", opts.Name, w.dir)
		}
	}
	if strings.TrimSpace(opts.ScopePath) == "" {
		return nil, errors.New("--scope is required")
	}
	scopeBytes, err := os.ReadFile(opts.ScopePath)
	if err != nil {
		return nil, fmt.Errorf("read scope: %w", err)
	}
	engDir := filepath.Join(w.dir, opts.Name)
	if err := os.MkdirAll(engDir, 0o755); err != nil {
		return nil, err
	}
	eng := Engagement{Name: opts.Name, ScopeFile: opts.Name + "/scope.yaml", AddedAt: now.UTC().Format(time.RFC3339), Notes: opts.Notes}
	cleanup := func() { _ = os.RemoveAll(engDir) }
	if err := os.WriteFile(filepath.Join(engDir, "scope.yaml"), scopeBytes, 0o644); err != nil {
		cleanup()
		return nil, err
	}
	if p := strings.TrimSpace(opts.InventoryPath); p != "" {
		if data, err := os.ReadFile(p); err == nil {
			dest := filepath.Join(engDir, "inventory.json")
			if err := os.WriteFile(dest, data, 0o644); err != nil {
				cleanup()
				return nil, err
			}
			if sig, serr := os.ReadFile(p + ".sig"); serr == nil {
				_ = os.WriteFile(dest+".sig", sig, 0o644)
			}
			eng.InventoryFile = opts.Name + "/inventory.json"
		} else if !os.IsNotExist(err) {
			cleanup()
			return nil, fmt.Errorf("read inventory: %w", err)
		}
	}
	if p := strings.TrimSpace(opts.AuditPath); p != "" {
		if data, err := os.ReadFile(p); err == nil {
			dest := filepath.Join(engDir, "audit.jsonl")
			if err := os.WriteFile(dest, data, 0o644); err != nil {
				cleanup()
				return nil, err
			}
			eng.AuditLogFile = opts.Name + "/audit.jsonl"
		} else if !os.IsNotExist(err) {
			cleanup()
			return nil, err
		}
	}
	eng.SigningKeyRef = strings.TrimSpace(opts.SigningKeyRef)
	w.Engagements = append(w.Engagements, eng)
	if err := w.Save(); err != nil {
		cleanup()
		return nil, err
	}
	return &w.Engagements[len(w.Engagements)-1], nil
}

// EngagementDir returns the absolute engagement directory inside the workspace.
func (w *Workspace) EngagementDir(name string) string {
	return filepath.Join(w.dir, name)
}

// Resolve returns the absolute, workspace-confined path for a relative file of
// an engagement. An empty rel returns "".
func (w *Workspace) Resolve(rel string) (string, error) {
	return confine(w.dir, w.dir, rel)
}

// EngagementInventoryPath returns the engagement's inventory path. When the
// index does not list one, the conventional <name>/inventory.json is used if
// it exists.
func (w *Workspace) EngagementInventoryPath(e Engagement) (string, error) {
	if strings.TrimSpace(e.InventoryFile) != "" {
		return w.Resolve(e.InventoryFile)
	}
	conventional := filepath.Join(w.dir, e.Name, "inventory.json")
	if _, err := os.Stat(conventional); err == nil {
		return conventional, nil
	}
	return "", fmt.Errorf("engagement %q has no inventory file", e.Name)
}
