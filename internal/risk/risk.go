// Package risk turns observed inventory assets and baseline diffs into
// explainable ASM findings. It never sends traffic.
package risk

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"

	"github.com/Amirhosseing/mcpmap/internal/inventory"
	"github.com/Amirhosseing/mcpmap/internal/scope"
)

// Rule describes one ASM finding type.
type Rule struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	Severity       string   `json:"severity"`
	Description    string   `json:"description"`
	Recommendation string   `json:"recommendation"`
	Tags           []string `json:"tags,omitempty"`
}

// Finding is one risk finding tied to an asset.
type Finding struct {
	ID             string   `json:"id"`
	RuleID         string   `json:"rule_id"`
	Title          string   `json:"title"`
	Severity       string   `json:"severity"`
	AssetID        string   `json:"asset_id,omitempty"`
	URL            string   `json:"url,omitempty"`
	Host           string   `json:"host,omitempty"`
	Summary        string   `json:"summary"`
	Evidence       string   `json:"evidence,omitempty"`
	Recommendation string   `json:"recommendation,omitempty"`
	Tags           []string `json:"tags,omitempty"`
}

var rules = []Rule{
	{
		ID: "ASM-001", Title: "MCP server enumerates tools without authentication", Severity: "high",
		Description:    "The MCP initialize and tools/list JSON-RPC handshakes succeeded without credentials, exposing the tool inventory to unauthenticated clients. Critical when an exposed tool has a high-impact name/hint.",
		Recommendation: "Require authentication (OAuth 2.1/Bearer or mTLS) before tools/list; restrict network exposure to trusted gateways and verify tool calls enforce authorization independently of listing.",
		Tags:           []string{"mcp", "unauthenticated", "discovery"},
	},
	{
		ID: "ASM-002", Title: "MCP server exposes high-impact tools", Severity: "medium",
		Description:    "The MCP tools/list response includes tool names associated with command execution, writes, deletes, network fetches, database operations or admin actions, or tools marked destructiveHint.",
		Recommendation: "Review whether each high-impact tool is necessary on an externally reachable server, enforce per-tool authorization and approval, and split destructive tools onto an internal-only server.",
		Tags:           []string{"mcp", "capabilities", "high-impact"},
	},
	{
		ID: "ASM-003", Title: "Plaintext HTTP AI endpoint", Severity: "medium",
		Description:    "A reachable MCP, A2A or OAuth metadata endpoint uses unencrypted HTTP on a non-loopback host, exposing metadata and possibly tokens to interception.",
		Recommendation: "Serve MCP/A2A/OAuth endpoints over HTTPS with a valid certificate and redirect or disable plaintext HTTP.",
		Tags:           []string{"transport", "plaintext"},
	},
	{
		ID: "ASM-004", Title: "A2A agent card exposes skills without declared authentication", Severity: "high",
		Description:    "A reachable A2A agent card lists skills but declares no securitySchemes and no security requirements, indicating an unauthenticated agent surface.",
		Recommendation: "Declare and enforce authentication in the agent card (for example OAuth2 or API key security schemes) and require it on the A2A endpoint before exposing skills.",
		Tags:           []string{"a2a", "agent", "unauthenticated"},
	},
	{
		ID: "ASM-005", Title: "TLS certificate issue on AI endpoint", Severity: "low",
		Description:    "The TLS certificate presented by the endpoint is expired, expiring within 30 days, self-signed or does not match the hostname. Expired certificates are reported as high; expiringSoon/name mismatch as medium; self-signed as low.",
		Recommendation: "Install a valid certificate from a trusted CA for the exact hostname, automate renewal, and remove self-signed certificates from externally reachable endpoints.",
		Tags:           []string{"tls", "certificate"},
	},
	{
		ID: "ASM-006", Title: "OAuth dynamic client registration advertised", Severity: "low",
		Description:    "OAuth authorization-server metadata advertises a registration_endpoint, allowing clients to self-register. This can be intentional for MCP clients; validate whether open registration is intended and protected against abuse.",
		Recommendation: "Confirm dynamic client registration is required; otherwise remove registration_endpoint. If required, enforce redirect URI validation, client limits, terms acceptance and abuse monitoring.",
		Tags:           []string{"oauth", "registration"},
	},
	{
		ID: "ASM-007", Title: "New MCP or A2A asset since baseline", Severity: "medium",
		Description:    "A reachable MCP server or A2A agent was not present in the baseline inventory. New external AI surfaces can be shadow deployments or unapproved changes.",
		Recommendation: "Confirm ownership and business justification for the new asset, verify it is in scope and authenticated, and register it in the approved inventory.",
		Tags:           []string{"inventory", "diff", "shadow-ai"},
	},
	{
		ID: "ASM-008", Title: "MCP tools or A2A skills/auth changed since baseline", Severity: "high",
		Description:    "The MCP tools list, A2A skills, or authentication state changed between the baseline and current inventory. New tools or removed authentication can indicate a rug-pull or unsafe deployment.",
		Recommendation: "Review the exact changes, compare against approved change records, require authentication for all MCP/A2A surfaces, and re-baseline only after approval.",
		Tags:           []string{"inventory", "diff", "rug-pull"},
	},
}

// Rules returns all built-in ASM risk rules.
func Rules() []Rule {
	out := make([]Rule, len(rules))
	copy(out, rules)
	return out
}

var ruleByID = func() map[string]Rule {
	m := map[string]Rule{}
	for _, r := range rules {
		m[r.ID] = r
	}
	return m
}()

var highImpactToolRe = regexp.MustCompile(`(?i)(exec|shell|command|bash|terminal|run[_-]|execute|eval|delete|remove|drop|destroy|write|upload|deploy|admin|sudo|passwd|credential|secret|fetch|http|browser|sql|query|database|db[_-]|create|update|patch|refund|transfer|payment|file[_-]?write)`)

// HighImpactTools returns tool names that look high-leverage by name or destructiveHint.
func HighImpactTools(mcp *inventory.MCPInfo) []string {
	if mcp == nil {
		return nil
	}
	var out []string
	for _, t := range mcp.Tools {
		if highImpactToolRe.MatchString(t.Name) || (t.DestructiveHint != nil && *t.DestructiveHint) {
			out = append(out, t.Name)
		}
	}
	sort.Strings(out)
	return out
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// MeetsThreshold reports whether severity meets or exceeds threshold.
func MeetsThreshold(severity, threshold string) bool {
	t := strings.ToLower(strings.TrimSpace(threshold))
	if t == "" || t == "none" {
		return false
	}
	return severityRank(strings.ToLower(severity)) >= severityRank(t)
}

func findingID(ruleID, url string) string {
	sum := sha256.Sum256([]byte(ruleID + "|" + url))
	return ruleID + "-" + hex.EncodeToString(sum[:4])
}

func newFinding(ruleID, severity string, a inventory.Asset, summary, evidence string) Finding {
	r := ruleByID[ruleID]
	if severity == "" {
		severity = r.Severity
	}
	return Finding{
		ID:             findingID(ruleID, a.URL),
		RuleID:         ruleID,
		Title:          r.Title,
		Severity:       severity,
		AssetID:        a.ID,
		URL:            a.URL,
		Host:           a.Host,
		Summary:        summary,
		Evidence:       evidence,
		Recommendation: r.Recommendation,
		Tags:           append([]string(nil), r.Tags...),
	}
}

// Analyze runs all risk rules over an inventory and optional baseline diff.
func Analyze(inv inventory.Inventory, baseline *inventory.Inventory) []Finding {
	var findings []Finding
	for _, a := range inv.Assets {
		if a.State != inventory.StateReachable {
			continue
		}
		switch a.Kind {
		case inventory.KindMCP:
			if a.MCP != nil {
				hi := HighImpactTools(a.MCP)
				if a.MCP.Unauthenticated && len(a.MCP.Tools) > 0 {
					sev := "high"
					if len(hi) > 0 {
						sev = "critical"
					}
					names := toolNames(a.MCP.Tools)
					findings = append(findings, newFinding("ASM-001", sev, a,
						"MCP server enumerates tool inventory without authentication",
						"MCP initialize and tools/list succeeded without credentials; exposed tools: "+strings.Join(names, ", ")))
				}
				if len(hi) > 0 {
					findings = append(findings, newFinding("ASM-002", "medium", a,
						"MCP server exposes high-impact tool names",
						"high-impact tools: "+strings.Join(hi, ", ")+"; server: "+a.MCP.ServerName+"/"+a.MCP.ServerVersion))
				}
			}
		case inventory.KindA2A:
			if a.A2A != nil && len(a.A2A.Skills) > 0 && len(a.A2A.SecuritySchemes) == 0 && len(a.A2A.SecurityRequirements) == 0 {
				findings = append(findings, newFinding("ASM-004", "high", a,
					"A2A agent card exposes skills without declared authentication",
					"agent: "+a.A2A.Name+"; skills: "+strings.Join(a.A2A.Skills, ", ")+"; securitySchemes and security are empty"))
			}
		}
		if a.Scheme == "http" && !scope.IsLoopbackHost(a.Host) && (a.Kind == inventory.KindMCP || a.Kind == inventory.KindA2A || a.Kind == inventory.KindOAuth) {
			findings = append(findings, newFinding("ASM-003", "medium", a,
				"Plaintext HTTP endpoint for an AI service",
				"reachable over http:// on non-loopback host "+a.Host+"; kind: "+a.Kind))
		}
		if a.TLS != nil {
			var issues []string
			sev := "low"
			if a.TLS.Expired {
				issues = append(issues, "certificate expired on "+a.TLS.NotAfter)
				sev = "high"
			} else if a.TLS.DaysUntilExpiry <= 30 {
				issues = append(issues, "certificate expires within 30 days ("+a.TLS.NotAfter+")")
				sev = bumpSeverity(sev, "medium")
			}
			if !a.TLS.HostnameValid {
				issues = append(issues, "certificate does not match hostname "+a.Host)
				sev = bumpSeverity(sev, "medium")
			}
			if a.TLS.SelfSigned {
				issues = append(issues, "certificate is self-signed")
			}
			if len(issues) > 0 {
				findings = append(findings, newFinding("ASM-005", sev, a,
					"TLS certificate issue on "+a.Host,
					strings.Join(issues, "; ")+"; issuer: "+a.TLS.Issuer+"; sha256: "+short(a.TLS.SHA256)))
			}
		}
		if a.OAuth != nil && a.OAuth.RegistrationEndpoint != "" {
			findings = append(findings, newFinding("ASM-006", "low", a,
				"OAuth authorization server advertises dynamic client registration",
				"registration_endpoint: "+a.OAuth.RegistrationEndpoint+"; issuer: "+a.OAuth.Issuer))
		}
	}
	if baseline != nil {
		d := inventory.DiffInventories(*baseline, inv)
		for _, a := range d.Added {
			if a.State == inventory.StateReachable && (a.Kind == inventory.KindMCP || a.Kind == inventory.KindA2A) {
				findings = append(findings, newFinding("ASM-007", "medium", a,
					"New "+a.Kind+" asset since baseline",
					"asset URL not present in baseline inventory; state: "+a.State+"; source: "+a.Source))
			}
		}
		for _, ch := range d.Changed {
			if (ch.Kind == inventory.KindMCP || ch.Kind == inventory.KindA2A) && inventory.HasToolOrAuthChange(ch) {
				var a inventory.Asset
				for _, cand := range inv.Assets {
					if cand.URL == ch.URL {
						a = cand
						break
					}
				}
				if a.State != inventory.StateReachable {
					continue
				}
				findings = append(findings, newFinding("ASM-008", "high", a,
					"MCP tools or A2A skills/auth changed since baseline",
					strings.Join(ch.Changes, "; ")))
			}
		}
	}
	// Deduplicate by ID and sort.
	seen := map[string]bool{}
	out := findings[:0]
	for _, f := range findings {
		if seen[f.ID] {
			continue
		}
		seen[f.ID] = true
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := severityRank(a.Severity), severityRank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.URL < b.URL
	})
	return out
}

func bumpSeverity(cur, min string) string {
	if severityRank(cur) < severityRank(min) {
		return min
	}
	return cur
}

func toolNames(tools []inventory.Tool) []string {
	out := make([]string, 0, len(tools))
	for _, t := range tools {
		out = append(out, t.Name)
	}
	sort.Strings(out)
	return out
}

func short(s string) string {
	if len(s) > 16 {
		return s[:16] + "…"
	}
	return s
}
