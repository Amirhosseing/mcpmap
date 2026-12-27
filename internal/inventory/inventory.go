// Package inventory defines the MCPMap inventory format, deterministic
// serialization and baseline diffing.
package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	Schema           = "mcpmap.inventory/v1"
	KindMCP          = "mcp"
	KindA2A          = "a2a"
	KindOAuth        = "oauth_metadata"
	KindUnknown      = "unknown"
	KindCandidate    = "candidate"
	StateCandidate   = "candidate"
	StateReachable   = "reachable"
	StateNotFound    = "not_found"
	StateUnreachable = "unreachable"
	StateBlocked     = "blocked"
)

// Inventory is the saved external attack-surface snapshot.
type Inventory struct {
	Schema      string   `json:"schema"`
	GeneratedAt string   `json:"generated_at,omitempty"`
	Engagement  string   `json:"engagement,omitempty"`
	Sources     []string `json:"sources,omitempty"`
	Assets      []Asset  `json:"assets"`
}

// Asset is one discovered endpoint, candidate or AI-agent surface.
type Asset struct {
	ID         string            `json:"id"`
	URL        string            `json:"url"`
	Host       string            `json:"host"`
	IPs        []string          `json:"ips,omitempty"`
	Scheme     string            `json:"scheme"`
	Port       int               `json:"port,omitempty"`
	Path       string            `json:"path,omitempty"`
	Kind       string            `json:"kind"`
	State      string            `json:"state"`
	Status     int               `json:"status,omitempty"`
	Source     string            `json:"source,omitempty"`
	Sources    []string          `json:"sources,omitempty"`
	Server     string            `json:"server,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	TLS        *TLSInfo          `json:"tls,omitempty"`
	MCP        *MCPInfo          `json:"mcp,omitempty"`
	A2A        *A2AInfo          `json:"a2a,omitempty"`
	OAuth      *OAuthInfo        `json:"oauth,omitempty"`
	Error      string            `json:"error,omitempty"`
	ObservedAt string            `json:"observed_at,omitempty"`
}

// TLSInfo is the passive TLS certificate/connection observation.
//
// The first group of fields is the v0.1 leaf-certificate summary (unchanged).
// Chain, ChainValid, Issues and LeafKey* are additive v0.6 fields populated by
// active probes (and accepted from imported inventories).
type TLSInfo struct {
	Version         string   `json:"version,omitempty"`
	Cipher          string   `json:"cipher,omitempty"`
	Subject         string   `json:"subject,omitempty"`
	Issuer          string   `json:"issuer,omitempty"`
	DNSNames        []string `json:"dns_names,omitempty"`
	NotBefore       string   `json:"not_before,omitempty"`
	NotAfter        string   `json:"not_after,omitempty"`
	SHA256          string   `json:"sha256,omitempty"`
	SelfSigned      bool     `json:"self_signed,omitempty"`
	Expired         bool     `json:"expired,omitempty"`
	HostnameValid   bool     `json:"hostname_valid"`
	DaysUntilExpiry int      `json:"days_until_expiry"`

	// v0.6 additive fields.
	LeafKeyType     string        `json:"leaf_key_type,omitempty"`
	LeafKeyBits     int           `json:"leaf_key_bits,omitempty"`
	LeafSignature   string        `json:"leaf_signature_algorithm,omitempty"`
	Chain           []TLSCertInfo `json:"chain,omitempty"`
	ChainValid      *bool         `json:"chain_valid,omitempty"`
	ChainOrderOK    *bool         `json:"chain_order_ok,omitempty"`
	ChainVerifiedBy string        `json:"chain_verified_by,omitempty"`
	Issues          []string      `json:"issues,omitempty"`
}

// TLSCertInfo is one certificate as presented by the endpoint, in wire order
// (index 0 is the leaf). Only parsed metadata is stored, never raw DER.
type TLSCertInfo struct {
	Index           int      `json:"index"`
	Subject         string   `json:"subject"`
	Issuer          string   `json:"issuer"`
	DNSNames        []string `json:"dns_names,omitempty"`
	IPAddresses     []string `json:"ip_addresses,omitempty"`
	NotBefore       string   `json:"not_before"`
	NotAfter        string   `json:"not_after"`
	KeyType         string   `json:"key_type,omitempty"`
	KeyBits         int      `json:"key_bits,omitempty"`
	SignatureAlgo   string   `json:"signature_algorithm,omitempty"`
	SHA256          string   `json:"sha256"`
	IsCA            bool     `json:"is_ca"`
	SelfSigned      bool     `json:"self_signed"`
	Expired         bool     `json:"expired,omitempty"`
	NotYetValid     bool     `json:"not_yet_valid,omitempty"`
	SignedByNext    *bool    `json:"signed_by_next,omitempty"`
	IssuerOfNext    bool     `json:"issuer_of_next,omitempty"`
	OrderIssue      string   `json:"order_issue,omitempty"`
	KeyWeak         bool     `json:"key_weak,omitempty"`
	SignatureWeak   bool     `json:"signature_weak,omitempty"`
	DaysUntilExpiry int      `json:"days_until_expiry"`
}

// MCPInfo is the result of safe read-only MCP initialize/tools-list probing.
type MCPInfo struct {
	ServerName      string   `json:"server_name,omitempty"`
	ServerVersion   string   `json:"server_version,omitempty"`
	ProtocolVersion string   `json:"protocol_version,omitempty"`
	Capabilities    []string `json:"capabilities,omitempty"`
	Tools           []Tool   `json:"tools,omitempty"`
	AuthRequired    bool     `json:"auth_required"`
	Unauthenticated bool     `json:"unauthenticated,omitempty"`
	AuthSchemes     []string `json:"auth_schemes,omitempty"`
}

// Tool is MCP tool metadata from tools/list. AgentIR never calls tools.
type Tool struct {
	Name            string `json:"name"`
	Description     string `json:"description,omitempty"`
	ReadOnlyHint    *bool  `json:"read_only_hint,omitempty"`
	DestructiveHint *bool  `json:"destructive_hint,omitempty"`
}

// A2AInfo is the parsed Agent2Agent agent card.
type A2AInfo struct {
	Name                 string   `json:"name,omitempty"`
	Description          string   `json:"description,omitempty"`
	URL                  string   `json:"url,omitempty"`
	Version              string   `json:"version,omitempty"`
	Skills               []string `json:"skills,omitempty"`
	SecuritySchemes      []string `json:"security_schemes,omitempty"`
	SecurityRequirements []string `json:"security_requirements,omitempty"`
	Capabilities         []string `json:"capabilities,omitempty"`
}

// OAuthInfo is parsed OAuth protected-resource / authorization-server metadata.
type OAuthInfo struct {
	Issuer               string   `json:"issuer,omitempty"`
	AuthorizationServers []string `json:"authorization_servers,omitempty"`
	ScopesSupported      []string `json:"scopes_supported,omitempty"`
	RegistrationEndpoint string   `json:"registration_endpoint,omitempty"`
	BearerMethods        []string `json:"bearer_methods_supported,omitempty"`
}

// AssetID returns the deterministic asset ID for a URL (fragment ignored).
func AssetID(rawURL string) string {
	u := strings.TrimSpace(rawURL)
	if i := strings.Index(u, "#"); i >= 0 {
		u = u[:i]
	}
	sum := sha256.Sum256([]byte(u))
	return "asset:" + hex.EncodeToString(sum[:6])
}

// Normalize sorts assets, fills IDs if missing and deduplicates by ID/URL.
func (inv *Inventory) Normalize() {
	if inv.Schema == "" {
		inv.Schema = Schema
	}
	inv.Sources = uniqueSorted(inv.Sources)
	seen := map[string]bool{}
	out := inv.Assets[:0]
	for _, a := range inv.Assets {
		if a.URL == "" {
			continue
		}
		if a.ID == "" {
			a.ID = AssetID(a.URL)
		}
		a.IPs = uniqueSorted(a.IPs)
		// Sources lists the atomic evidence labels (source split on "+", plus
		// any explicit extra sources such as imported Shodan/Censys evidence).
		if a.Source != "" {
			for _, part := range strings.Split(a.Source, "+") {
				if part = strings.TrimSpace(part); part != "" {
					a.Sources = append(a.Sources, part)
				}
			}
		}
		a.Sources = uniqueSorted(a.Sources)
		key := a.ID + "|" + a.URL
		if seen[key] {
			continue
		}
		seen[key] = true
		if a.Headers != nil {
			h := map[string]string{}
			for k, v := range a.Headers {
				if v != "" {
					h[k] = v
				}
			}
			if len(h) == 0 {
				a.Headers = nil
			} else {
				a.Headers = h
			}
		}
		if a.TLS != nil {
			a.TLS.DNSNames = uniqueSorted(a.TLS.DNSNames)
			a.TLS.Issues = uniqueSorted(a.TLS.Issues)
		}
		out = append(out, a)
	}
	inv.Assets = out
	sort.SliceStable(inv.Assets, func(i, j int) bool {
		if inv.Assets[i].URL != inv.Assets[j].URL {
			return inv.Assets[i].URL < inv.Assets[j].URL
		}
		return inv.Assets[i].ID < inv.Assets[j].ID
	})
}

// MergeAssetSources records extra passive evidence sources (for example
// "shodan" or "censys") on an existing asset without overwriting the primary
// source. It is used when imported candidates dedupe with discovered assets.
func MergeAssetSources(a *Asset, sources ...string) {
	if a == nil {
		return
	}
	if a.Source != "" {
		for _, part := range strings.Split(a.Source, "+") {
			if part = strings.TrimSpace(part); part != "" {
				a.Sources = append(a.Sources, part)
			}
		}
	}
	a.Sources = append(a.Sources, sources...)
	a.Sources = uniqueSorted(a.Sources)
}

func uniqueSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// Marshal serializes an inventory deterministically.
func Marshal(inv Inventory) ([]byte, error) {
	inv.Normalize()
	b, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Save writes an inventory file.
func Save(inv Inventory, path string) error {
	b, err := Marshal(inv)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, b, 0o644)
}

// Load reads and validates an inventory file.
func Load(path string) (Inventory, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Inventory{}, err
	}
	var inv Inventory
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&inv); err != nil {
		return Inventory{}, fmt.Errorf("parse inventory: %w", err)
	}
	if inv.Schema != Schema {
		return Inventory{}, fmt.Errorf("unsupported inventory schema %q (want %q)", inv.Schema, Schema)
	}
	seen := map[string]bool{}
	for _, a := range inv.Assets {
		if a.URL == "" || a.ID == "" {
			return Inventory{}, fmt.Errorf("inventory asset missing id or url")
		}
		if seen[a.ID+"|"+a.URL] {
			return Inventory{}, fmt.Errorf("duplicate inventory asset %s", a.URL)
		}
		seen[a.ID+"|"+a.URL] = true
	}
	return inv, nil
}

// Change describes differences for one asset URL present in both inventories.
type Change struct {
	ID      string   `json:"id"`
	URL     string   `json:"url"`
	Kind    string   `json:"kind"`
	Changes []string `json:"changes"`
}

// Diff is the baseline comparison result.
type Diff struct {
	BaselineGeneratedAt string   `json:"baseline_generated_at,omitempty"`
	CurrentGeneratedAt  string   `json:"current_generated_at,omitempty"`
	Added               []Asset  `json:"added,omitempty"`
	Removed             []Asset  `json:"removed,omitempty"`
	Changed             []Change `json:"changed,omitempty"`
}

// Summary counts diff categories.
func (d Diff) Summary() (added, removed, changed int) {
	return len(d.Added), len(d.Removed), len(d.Changed)
}

func assetByURL(inv Inventory) map[string]Asset {
	m := map[string]Asset{}
	for _, a := range inv.Assets {
		m[a.URL] = a
	}
	return m
}

func toolNames(tools []Tool) []string {
	out := make([]string, 0, len(tools))
	for _, t := range tools {
		out = append(out, t.Name)
	}
	sort.Strings(out)
	return out
}

func stringSetDiff(oldList, newList []string) (added, removed []string) {
	oldSet, newSet := map[string]bool{}, map[string]bool{}
	for _, s := range oldList {
		oldSet[s] = true
	}
	for _, s := range newList {
		newSet[s] = true
	}
	for _, s := range sortedKeys(newSet) {
		if !oldSet[s] {
			added = append(added, s)
		}
	}
	for _, s := range sortedKeys(oldSet) {
		if !newSet[s] {
			removed = append(removed, s)
		}
	}
	return added, removed
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func boolWord(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// DiffInventories compares two inventories keyed by asset URL.
func DiffInventories(oldInv, newInv Inventory) Diff {
	d := Diff{BaselineGeneratedAt: oldInv.GeneratedAt, CurrentGeneratedAt: newInv.GeneratedAt}
	oldMap, newMap := assetByURL(oldInv), assetByURL(newInv)
	newNorm, oldNorm := newInv, oldInv
	newNorm.Normalize()
	oldNorm.Normalize()
	for _, a := range newNorm.Assets {
		if _, ok := oldMap[a.URL]; !ok {
			d.Added = append(d.Added, a)
		}
	}
	for _, a := range oldNorm.Assets {
		if _, ok := newMap[a.URL]; !ok {
			d.Removed = append(d.Removed, a)
		}
	}
	for _, url := range sortedAssetURLs(newNorm.Assets) {
		oldA, ok := oldMap[url]
		if !ok {
			continue
		}
		var newA Asset
		for _, a := range newNorm.Assets {
			if a.URL == url {
				newA = a
				break
			}
		}
		var changes []string
		if oldA.Kind != newA.Kind {
			changes = append(changes, fmt.Sprintf("kind: %s -> %s", oldA.Kind, newA.Kind))
		}
		if oldA.State != newA.State {
			changes = append(changes, fmt.Sprintf("state: %s -> %s", oldA.State, newA.State))
		}
		if oldA.Status != newA.Status {
			changes = append(changes, fmt.Sprintf("status: %d -> %d", oldA.Status, newA.Status))
		}
		if (oldA.MCP == nil) != (newA.MCP == nil) {
			changes = append(changes, "mcp: presence changed")
		}
		if oldA.MCP != nil && newA.MCP != nil {
			added, removed := stringSetDiff(toolNames(oldA.MCP.Tools), toolNames(newA.MCP.Tools))
			if len(added) > 0 {
				changes = append(changes, "tools_added: "+strings.Join(added, ", "))
			}
			if len(removed) > 0 {
				changes = append(changes, "tools_removed: "+strings.Join(removed, ", "))
			}
			if oldA.MCP.AuthRequired != newA.MCP.AuthRequired {
				changes = append(changes, "auth_required: "+boolWord(oldA.MCP.AuthRequired)+" -> "+boolWord(newA.MCP.AuthRequired))
			}
			if oldA.MCP.Unauthenticated != newA.MCP.Unauthenticated {
				changes = append(changes, "unauthenticated: "+boolWord(oldA.MCP.Unauthenticated)+" -> "+boolWord(newA.MCP.Unauthenticated))
			}
			if oldA.MCP.ServerVersion != newA.MCP.ServerVersion || oldA.MCP.ProtocolVersion != newA.MCP.ProtocolVersion {
				changes = append(changes, fmt.Sprintf("mcp_version: %s/%s -> %s/%s", oldA.MCP.ServerVersion, oldA.MCP.ProtocolVersion, newA.MCP.ServerVersion, newA.MCP.ProtocolVersion))
			}
		}
		if (oldA.A2A == nil) != (newA.A2A == nil) {
			changes = append(changes, "a2a: presence changed")
		}
		if oldA.A2A != nil && newA.A2A != nil {
			added, removed := stringSetDiff(oldA.A2A.Skills, newA.A2A.Skills)
			if len(added) > 0 {
				changes = append(changes, "skills_added: "+strings.Join(added, ", "))
			}
			if len(removed) > 0 {
				changes = append(changes, "skills_removed: "+strings.Join(removed, ", "))
			}
			if len(oldA.A2A.SecuritySchemes) != len(newA.A2A.SecuritySchemes) {
				changes = append(changes, fmt.Sprintf("security_schemes: %d -> %d", len(oldA.A2A.SecuritySchemes), len(newA.A2A.SecuritySchemes)))
			}
			if oldA.A2A.Version != newA.A2A.Version {
				changes = append(changes, fmt.Sprintf("a2a_version: %s -> %s", oldA.A2A.Version, newA.A2A.Version))
			}
		}
		if (oldA.OAuth == nil) != (newA.OAuth == nil) {
			changes = append(changes, "oauth: presence changed")
		}
		if oldA.OAuth != nil && newA.OAuth != nil && oldA.OAuth.RegistrationEndpoint != newA.OAuth.RegistrationEndpoint {
			changes = append(changes, "oauth_registration_endpoint changed")
		}
		if oldA.TLS != nil && newA.TLS != nil && oldA.TLS.SHA256 != newA.TLS.SHA256 {
			changes = append(changes, "tls_certificate changed")
		}
		if len(changes) == 0 {
			continue
		}
		d.Changed = append(d.Changed, Change{ID: newA.ID, URL: url, Kind: newA.Kind, Changes: changes})
	}
	return d
}

func sortedAssetURLs(assets []Asset) []string {
	out := make([]string, 0, len(assets))
	for _, a := range assets {
		out = append(out, a.URL)
	}
	sort.Strings(out)
	return out
}

// HasToolOrAuthChange reports whether a change touches MCP tools, A2A skills,
// or authentication state.
func HasToolOrAuthChange(c Change) bool {
	for _, s := range c.Changes {
		for _, prefix := range []string{"tools_added", "tools_removed", "skills_added", "skills_removed", "auth_required", "unauthenticated"} {
			if strings.HasPrefix(s, prefix) {
				return true
			}
		}
	}
	return false
}
