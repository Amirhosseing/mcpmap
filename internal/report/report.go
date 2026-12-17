// Package report renders MCPMap scan reports. Reports include scope
// authorization metadata and audit-log references for every active scan.
package report

import (
	"encoding/json"
	"strings"

	"github.com/Amirhosseing/mcpmap/internal/discover"
	"github.com/Amirhosseing/mcpmap/internal/inventory"
	"github.com/Amirhosseing/mcpmap/internal/risk"
	"github.com/Amirhosseing/mcpmap/internal/scope"
)

// ScopeSummary is the authorization context shown in every report.
type ScopeSummary struct {
	AuthorizedBy           string   `json:"authorized_by"`
	ValidUntil             string   `json:"valid_until"`
	Contacts               []string `json:"contacts"`
	AllowedDomains         []string `json:"allowed_domains,omitempty"`
	AllowedCIDRs           []string `json:"allowed_cidrs,omitempty"`
	ActiveProbingRequested bool     `json:"active_probing_requested"`
	ActiveProbingPerformed bool     `json:"active_probing_performed"`
}

// Summary aggregates scan output.
type Summary struct {
	HostsDiscovered int            `json:"hosts_discovered"`
	Candidates      int            `json:"candidates"`
	Assets          int            `json:"assets"`
	MCPServers      int            `json:"mcp_servers"`
	A2AAgents       int            `json:"a2a_agents"`
	OAuthMetadata   int            `json:"oauth_metadata"`
	Requests        int            `json:"requests"`
	SkippedRequests int            `json:"skipped_requests"`
	Findings        int            `json:"findings"`
	BySeverity      map[string]int `json:"findings_by_severity"`
	BaselineAdded   int            `json:"baseline_added,omitempty"`
	BaselineRemoved int            `json:"baseline_removed,omitempty"`
	BaselineChanged int            `json:"baseline_changed,omitempty"`
}

// ScanReport is the JSON document emitted by `mcpmap scan --out json`.
type ScanReport struct {
	Schema      string            `json:"schema"`
	Tool        string            `json:"tool"`
	Version     string            `json:"version"`
	GeneratedAt string            `json:"generated_at"`
	Engagement  string            `json:"engagement"`
	Mode        string            `json:"mode"`
	Scope       ScopeSummary      `json:"scope"`
	Summary     Summary           `json:"summary"`
	Hosts       []discover.Host   `json:"hosts,omitempty"`
	Assets      []inventory.Asset `json:"assets"`
	Findings    []risk.Finding    `json:"findings"`
	Diff        *inventory.Diff   `json:"diff,omitempty"`
	AuditLog    string            `json:"audit_log,omitempty"`
	Warnings    []string          `json:"warnings,omitempty"`
}

// BuildOptions supplies report inputs.
type BuildOptions struct {
	Version             string
	GeneratedAt         string
	Engagement          string
	Mode                string
	Scope               *scope.Scope
	ActiveProbPerformed bool
	Hosts               []discover.Host
	Inventory           inventory.Inventory
	Findings            []risk.Finding
	Diff                *inventory.Diff
	AuditLog            string
	Requests            int
	Skipped             int
	Warnings            []string
}

// Build constructs a ScanReport.
func Build(o BuildOptions) ScanReport {
	inv := o.Inventory
	inv.Normalize()
	findings := append([]risk.Finding(nil), o.Findings...)
	if findings == nil {
		findings = []risk.Finding{}
	}
	sev := map[string]int{}
	mcpCount, a2aCount, oauthCount := 0, 0, 0
	for _, a := range inv.Assets {
		if a.State != inventory.StateReachable {
			continue
		}
		switch a.Kind {
		case inventory.KindMCP:
			mcpCount++
		case inventory.KindA2A:
			a2aCount++
		case inventory.KindOAuth:
			oauthCount++
		}
	}
	for _, f := range findings {
		sev[f.Severity]++
	}
	ss := ScopeSummary{}
	if o.Scope != nil {
		ss = ScopeSummary{
			AuthorizedBy: o.Scope.Authorization.AuthorizedBy, ValidUntil: o.Scope.Authorization.ValidUntil,
			Contacts:               append([]string(nil), o.Scope.Authorization.Contacts...),
			AllowedDomains:         append([]string(nil), o.Scope.AllowedDomains...),
			AllowedCIDRs:           append([]string(nil), o.Scope.AllowedCIDRs...),
			ActiveProbingRequested: o.Scope.ActiveProbing, ActiveProbingPerformed: o.ActiveProbPerformed,
		}
	}
	sum := Summary{
		HostsDiscovered: len(o.Hosts), Candidates: len(inv.Assets), Assets: len(inv.Assets),
		MCPServers: mcpCount, A2AAgents: a2aCount, OAuthMetadata: oauthCount,
		Requests: o.Requests, SkippedRequests: o.Skipped, Findings: len(findings), BySeverity: sev,
	}
	if o.Diff != nil {
		sum.BaselineAdded, sum.BaselineRemoved, sum.BaselineChanged = o.Diff.Summary()
	}
	return ScanReport{
		Schema: "mcpmap.report/v1", Tool: "mcpmap", Version: o.Version, GeneratedAt: o.GeneratedAt,
		Engagement: o.Engagement, Mode: o.Mode, Scope: ss, Summary: sum,
		Hosts: o.Hosts, Assets: inv.Assets, Findings: findings, Diff: o.Diff, AuditLog: o.AuditLog, Warnings: o.Warnings,
	}
}

// RenderJSON renders the report as JSON.
func RenderJSON(r ScanReport) (string, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

// RenderText renders a terminal-friendly report.
func RenderText(r ScanReport) string {
	var b strings.Builder
	b.WriteString("MCPMap " + r.Version + "\n")
	b.WriteString("──────────────────────────────────────────────────────────────────────\n")
	b.WriteString("Engagement: " + r.Engagement + "   mode: " + r.Mode + "   generated: " + r.GeneratedAt + "\n")
	b.WriteString("Authorization: " + r.Scope.AuthorizedBy + "   valid until: " + r.Scope.ValidUntil + "   contacts: " + strings.Join(r.Scope.Contacts, ", ") + "\n")
	b.WriteString("Scope: domains=" + strings.Join(r.Scope.AllowedDomains, ",") + " cidrs=" + strings.Join(r.Scope.AllowedCIDRs, ",") + "\n")
	sev := r.Summary.BySeverity
	b.WriteString("Hosts: " + itoa(r.Summary.HostsDiscovered) + "   Candidates: " + itoa(r.Summary.Candidates) + "   Requests: " + itoa(r.Summary.Requests) + "   Skipped: " + itoa(r.Summary.SkippedRequests) + "\n")
	b.WriteString("Assets: MCP=" + itoa(r.Summary.MCPServers) + " A2A=" + itoa(r.Summary.A2AAgents) + " OAuthMetadata=" + itoa(r.Summary.OAuthMetadata) + "\n")
	b.WriteString("Findings: " + itoa(r.Summary.Findings) + "  (critical " + itoa(sev["critical"]) + ", high " + itoa(sev["high"]) + ", medium " + itoa(sev["medium"]) + ", low " + itoa(sev["low"]) + ")\n")
	if r.Diff != nil {
		b.WriteString("Baseline diff: added=" + itoa(r.Summary.BaselineAdded) + " removed=" + itoa(r.Summary.BaselineRemoved) + " changed=" + itoa(r.Summary.BaselineChanged) + "\n")
	}
	if r.AuditLog != "" {
		b.WriteString("Audit log: " + r.AuditLog + "\n")
	}
	for _, w := range r.Warnings {
		b.WriteString("warning: " + w + "\n")
	}
	if len(r.Findings) == 0 {
		b.WriteString("\nNo findings.\n")
	} else {
		b.WriteString("\n")
		for i, f := range r.Findings {
			b.WriteString("[" + strings.ToUpper(f.Severity) + "] " + f.RuleID + "  " + f.Title + "\n")
			b.WriteString("  id: " + f.ID + "\n")
			b.WriteString("  asset: " + f.URL + "\n")
			b.WriteString("  summary: " + f.Summary + "\n")
			b.WriteString("  evidence: " + f.Evidence + "\n")
			b.WriteString("  next: " + f.Recommendation + "\n")
			if i < len(r.Findings)-1 {
				b.WriteString("\n")
			}
		}
	}
	if len(r.Hosts) > 0 {
		b.WriteString("\nHosts:\n")
		for _, h := range r.Hosts {
			b.WriteString("  " + h.Name + "  ips=" + strings.Join(h.IPs, ",") + "  source=" + h.Source + "\n")
		}
	}
	if len(r.Assets) > 0 {
		b.WriteString("\nAssets:\n")
		for _, a := range r.Assets {
			line := "  " + a.URL + "  kind=" + a.Kind + " state=" + a.State
			if a.Status > 0 {
				line += " status=" + itoa(a.Status)
			}
			if a.MCP != nil {
				line += " tools=" + itoa(len(a.MCP.Tools))
				if a.MCP.Unauthenticated {
					line += " unauth=true"
				}
				if a.MCP.AuthRequired {
					line += " auth_required=true"
				}
			}
			if a.A2A != nil {
				line += " skills=" + itoa(len(a.A2A.Skills))
			}
			if a.Error != "" {
				line += " error=" + a.Error
			}
			b.WriteString(line + "\n")
		}
	}
	if r.Diff != nil && (len(r.Diff.Added) > 0 || len(r.Diff.Removed) > 0 || len(r.Diff.Changed) > 0) {
		b.WriteString("\nBaseline diff:\n")
		for _, a := range r.Diff.Added {
			b.WriteString("  + " + a.URL + " (" + a.Kind + ")\n")
		}
		for _, a := range r.Diff.Removed {
			b.WriteString("  - " + a.URL + " (" + a.Kind + ")\n")
		}
		for _, ch := range r.Diff.Changed {
			b.WriteString("  ~ " + ch.URL + ": " + strings.Join(ch.Changes, "; ") + "\n")
		}
	}
	return b.String()
}

// RenderMarkdown renders a Markdown report.
func RenderMarkdown(r ScanReport) string {
	var b strings.Builder
	b.WriteString("# MCPMap report\n\n")
	b.WriteString("**Engagement:** `" + r.Engagement + "` · **Mode:** `" + r.Mode + "` · **Generated:** " + r.GeneratedAt + "\n\n")
	b.WriteString("**Authorization:** " + r.Scope.AuthorizedBy + " · valid until " + r.Scope.ValidUntil + " · contacts: " + strings.Join(r.Scope.Contacts, ", ") + "\n\n")
	b.WriteString("| Metric | Value |\n|---|---:|\n")
	b.WriteString("| Hosts discovered | " + itoa(r.Summary.HostsDiscovered) + " |\n")
	b.WriteString("| Candidates / assets | " + itoa(r.Summary.Candidates) + " |\n")
	b.WriteString("| HTTP requests | " + itoa(r.Summary.Requests) + " |\n")
	b.WriteString("| MCP servers | " + itoa(r.Summary.MCPServers) + " |\n")
	b.WriteString("| A2A agents | " + itoa(r.Summary.A2AAgents) + " |\n")
	b.WriteString("| OAuth metadata | " + itoa(r.Summary.OAuthMetadata) + " |\n")
	b.WriteString("| Findings | " + itoa(r.Summary.Findings) + " |\n\n")
	if len(r.Findings) > 0 {
		b.WriteString("## Findings\n\n| Severity | Rule | Asset | Summary |\n|---|---|---|---|\n")
		for _, f := range r.Findings {
			b.WriteString("| " + strings.ToUpper(f.Severity) + " | " + f.RuleID + " | `" + mdCell(f.URL) + "` | " + mdCell(f.Summary) + " |\n")
		}
		b.WriteString("\n")
		for _, f := range r.Findings {
			if f.RuleID == "ASM-007" || f.RuleID == "ASM-008" {
				continue
			}
			b.WriteString("### " + f.RuleID + " — " + f.Title + "\n\n")
			b.WriteString("- **Asset:** `" + f.URL + "`\n- **Evidence:** " + f.Evidence + "\n- **Next:** " + f.Recommendation + "\n\n")
		}
	}
	if len(r.Assets) > 0 {
		b.WriteString("## Assets\n\n| URL | Kind | State | Status | Tools/Skills | Notes |\n|---|---|---|---:|---|---|\n")
		for _, a := range r.Assets {
			extra := ""
			if a.MCP != nil {
				extra = "tools=" + itoa(len(a.MCP.Tools))
				if a.MCP.Unauthenticated {
					extra += " unauth"
				}
			} else if a.A2A != nil {
				extra = "skills=" + itoa(len(a.A2A.Skills))
				if len(a.A2A.SecuritySchemes) == 0 {
					extra += " no-security-schemes"
				}
			} else if a.OAuth != nil && a.OAuth.RegistrationEndpoint != "" {
				extra = "dynamic-registration"
			}
			b.WriteString("| `" + mdCell(a.URL) + "` | " + a.Kind + " | " + a.State + " | " + itoa(a.Status) + " | " + extra + " | " + mdCell(a.Error) + " |\n")
		}
	}
	return b.String()
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
