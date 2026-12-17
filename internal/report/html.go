package report

import (
	"bytes"
	"html/template"
	"strings"

	"github.com/Amirhosseing/mcpmap/internal/discover"
)

type htmlFinding struct {
	ID, Severity, RuleID, Title, URL, Summary, Evidence, Recommendation string
}

type htmlAsset struct {
	URL, Kind, State, Status, Info, TLS, Error string
}

type htmlDiff struct {
	Added, Removed []string
	Changed        []string
}

type htmlData struct {
	Version, GeneratedAt, Engagement, Mode string
	AuthorizedBy, ValidUntil, Contacts     string
	AllowedDomains, AllowedCIDRs           string
	ActivePerformed                        bool
	Hosts, Candidates, Requests            int
	Skipped, MCPs, A2As, OAuths, Findings  int
	Critical, High, Medium, Low            int
	Diff                                   *htmlDiff
	Items                                  []htmlFinding
	Assets                                 []htmlAsset
	HostsList                              []discover.Host
	AuditLog                               string
	Warnings                               []string
}

var htmlTemplate = template.Must(template.New("mcpmap").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MCPMap Report</title>
<style>
:root { --bg:#0b1020; --panel:#121a2f; --line:#24304f; --text:#e7ecf7; --muted:#93a1c0; --crit:#ff5d6c; --high:#ff9252; --med:#ffd166; --low:#6ecbff; --accent:#7dd3fc; --ok:#4ade80; }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--text); font:15px/1.55 ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif; }
main { max-width: 1120px; margin: 0 auto; padding: 40px 24px 80px; }
header { display:flex; justify-content:space-between; align-items:baseline; gap:16px; flex-wrap:wrap; border-bottom:1px solid var(--line); padding-bottom:18px; margin-bottom:22px; }
h1 { margin:0; font-size:26px; letter-spacing:-0.02em; }
.brand { color:var(--accent); }
.sub { color:var(--muted); font-size:13px; }
.auth { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:12px 16px; color:var(--muted); font-size:12.5px; margin-bottom:20px; overflow-wrap:anywhere; }
.auth b { color:var(--text); }
.stats { display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:12px; margin-bottom:24px; }
.stat { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:14px 16px; }
.stat b { display:block; font-size:24px; }
.stat span { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:0.08em; }
.bar { display:flex; gap:8px; flex-wrap:wrap; margin: 0 0 20px; }
.pill { border-radius:999px; padding:4px 10px; font-size:12px; font-weight:700; border:1px solid var(--line); }
.critical { color:var(--crit); border-color:rgba(255,93,108,.4); background:rgba(255,93,108,.08); }
.high { color:var(--high); border-color:rgba(255,146,82,.4); background:rgba(255,146,82,.08); }
.medium { color:var(--med); border-color:rgba(255,209,102,.4); background:rgba(255,209,102,.08); }
.low { color:var(--low); border-color:rgba(110,203,255,.4); background:rgba(110,203,255,.08); }
h2 { font-size:19px; margin:28px 0 12px; }
.finding { background:var(--panel); border:1px solid var(--line); border-left:4px solid var(--line); border-radius:10px; padding:18px 20px; margin-bottom:14px; }
.finding.critical { border-left-color:var(--crit); }
.finding.high { border-left-color:var(--high); }
.finding.medium { border-left-color:var(--med); }
.finding.low { border-left-color:var(--low); }
.finding h3 { margin:0 0 6px; font-size:17px; }
.finding h3 .id { color:var(--accent); font-family:ui-monospace, SFMono-Regular, Consolas, monospace; margin-right:8px; }
.fid, .meta { color:var(--muted); font-size:12.5px; font-family:ui-monospace, SFMono-Regular, Consolas, monospace; margin:4px 0; overflow-wrap:anywhere; }
.evidence { margin:10px 0; padding:10px 12px; border-radius:8px; background:#0a0f1c; border:1px solid var(--line); font-family:ui-monospace, SFMono-Regular, Consolas, monospace; font-size:12.5px; overflow-wrap:anywhere; }
.next { margin-top:10px; padding:10px 12px; border-radius:8px; background:rgba(74,222,128,.06); border:1px solid rgba(74,222,128,.25); }
.next strong { color:var(--ok); }
.empty { background:rgba(74,222,128,.08); border:1px solid rgba(74,222,128,.35); color:#b9f6ca; border-radius:10px; padding:18px; }
table { width:100%; border-collapse:collapse; font-size:12.5px; background:var(--panel); border:1px solid var(--line); }
th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); vertical-align:top; }
th { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.06em; background:#0f1729; }
td.mono { font-family:ui-monospace, SFMono-Regular, Consolas, monospace; overflow-wrap:anywhere; }
tr:last-child td { border-bottom:0; }
.warn { color:var(--muted); font-size:12.5px; }
footer { margin-top:32px; color:var(--muted); font-size:12px; border-top:1px solid var(--line); padding-top:14px; }
</style>
</head>
<body>
<main>
<header>
  <h1><span class="brand">MCP</span>Map</h1>
  <div class="sub">v{{.Version}} · external attack surface for MCP, A2A and agent endpoints · {{.GeneratedAt}}</div>
</header>
<div class="auth">
  <b>Engagement:</b> {{.Engagement}} · <b>Mode:</b> {{.Mode}} · <b>Authorization:</b> {{.AuthorizedBy}} (valid until {{.ValidUntil}}) · <b>Contacts:</b> {{.Contacts}}<br>
  <b>Allowed domains:</b> {{.AllowedDomains}} · <b>Allowed CIDRs:</b> {{.AllowedCIDRs}} · <b>Active probes performed:</b> {{.ActivePerformed}}{{if .AuditLog}} · <b>Audit log:</b> {{.AuditLog}}{{end}}
</div>
<section class="stats">
  <div class="stat"><b>{{.Findings}}</b><span>Findings</span></div>
  <div class="stat"><b>{{.Hosts}}</b><span>Hosts</span></div>
  <div class="stat"><b>{{.MCPS}}</b><span>MCP servers</span></div>
  <div class="stat"><b>{{.A2As}}</b><span>A2A agents</span></div>
  <div class="stat"><b>{{.Requests}}</b><span>HTTP requests</span></div>
  <div class="stat"><b>{{.Skipped}}</b><span>Budget skips</span></div>
</section>
{{if .Findings}}
<div class="bar">
  {{if .Critical}}<span class="pill critical">CRITICAL {{.Critical}}</span>{{end}}
  {{if .High}}<span class="pill high">HIGH {{.High}}</span>{{end}}
  {{if .Medium}}<span class="pill medium">MEDIUM {{.Medium}}</span>{{end}}
  {{if .Low}}<span class="pill low">LOW {{.Low}}</span>{{end}}
</div>
{{range .Items}}
<article class="finding {{.Severity}}">
  <h3><span class="id">{{.RuleID}}</span>{{.Title}}</h3>
  <div class="fid">finding id: {{.ID}}</div>
  <div class="meta">asset: {{.URL}}</div>
  <div>{{.Summary}}</div>
  <div class="evidence">{{.Evidence}}</div>
  <div class="next"><strong>Next:</strong> {{.Recommendation}}</div>
</article>
{{end}}
{{else}}
<div class="empty">No ASM findings. {{if not .ActivePerformed}}Passive/plan mode only: no active probes were performed.{{else}}Review assets and re-baseline after validation.{{end}}</div>
{{end}}
{{if .Warnings}}<h2>Warnings</h2>{{range .Warnings}}<div class="warn">! {{.}}</div>{{end}}{{end}}
{{if .Diff}}
<h2>Baseline diff</h2>
{{if .Diff.Added}}<div class="evidence">+ added: {{range .Diff.Added}}<div>{{.}}</div>{{end}}</div>{{end}}
{{if .Diff.Removed}}<div class="evidence">- removed: {{range .Diff.Removed}}<div>{{.}}</div>{{end}}</div>{{end}}
{{if .Diff.Changed}}<div class="evidence">~ changed: {{range .Diff.Changed}}<div>{{.}}</div>{{end}}</div>{{end}}
{{end}}
{{if .Assets}}
<h2>Assets</h2>
<table>
<thead><tr><th>URL</th><th>Kind</th><th>State</th><th>Status</th><th>Details</th><th>Error</th></tr></thead>
<tbody>
{{range .Assets}}<tr><td class="mono">{{.URL}}</td><td>{{.Kind}}</td><td>{{.State}}</td><td>{{.Status}}</td><td class="mono">{{.Info}}{{if .TLS}}<br>{{.TLS}}{{end}}</td><td class="mono">{{.Error}}</td></tr>
{{end}}</tbody>
</table>
{{end}}
{{if .HostsList}}
<h2>Discovered hosts</h2>
<table>
<thead><tr><th>Host</th><th>IPs</th><th>Source</th></tr></thead>
<tbody>
{{range .HostsList}}<tr><td class="mono">{{.Name}}</td><td class="mono">{{.IPs}}</td><td>{{.Source}}</td></tr>
{{end}}</tbody>
</table>
{{end}}
<footer>Generated offline by MCPMap from authorized, rate-limited, read-only probes. Findings are exposure leads; verify ownership and exploitability through authorized manual review. Scope, request counts and every request are recorded in the audit log.</footer>
</main>
</body>
</html>
`))

// RenderHTML renders a self-contained HTML report.
func RenderHTML(r ScanReport) (string, error) {
	sev := r.Summary.BySeverity
	data := htmlData{
		Version: r.Version, GeneratedAt: r.GeneratedAt, Engagement: r.Engagement, Mode: r.Mode,
		AuthorizedBy: r.Scope.AuthorizedBy, ValidUntil: r.Scope.ValidUntil, Contacts: strings.Join(r.Scope.Contacts, ", "),
		AllowedDomains: strings.Join(r.Scope.AllowedDomains, ", "), AllowedCIDRs: strings.Join(r.Scope.AllowedCIDRs, ", "),
		ActivePerformed: r.Scope.ActiveProbingPerformed, Hosts: r.Summary.HostsDiscovered, Candidates: r.Summary.Candidates,
		Requests: r.Summary.Requests, Skipped: r.Summary.SkippedRequests, MCPs: r.Summary.MCPServers, A2As: r.Summary.A2AAgents,
		OAuths: r.Summary.OAuthMetadata, Findings: r.Summary.Findings, Critical: sev["critical"], High: sev["high"],
		Medium: sev["medium"], Low: sev["low"], HostsList: r.Hosts, AuditLog: r.AuditLog, Warnings: r.Warnings,
	}
	for _, f := range r.Findings {
		data.Items = append(data.Items, htmlFinding{f.ID, f.Severity, f.RuleID, f.Title, f.URL, f.Summary, f.Evidence, f.Recommendation})
	}
	for _, a := range r.Assets {
		ha := htmlAsset{URL: a.URL, Kind: a.Kind, State: a.State, Error: a.Error}
		if a.Status > 0 {
			ha.Status = itoa(a.Status)
		}
		if a.MCP != nil {
			ha.Info = "tools=" + itoa(len(a.MCP.Tools))
			if a.MCP.Unauthenticated {
				ha.Info += " unauth"
			}
			if a.MCP.AuthRequired {
				ha.Info += " auth_required"
			}
			if a.MCP.ServerName != "" {
				ha.Info += " · " + a.MCP.ServerName + "/" + a.MCP.ServerVersion
			}
		} else if a.A2A != nil {
			ha.Info = "skills=" + itoa(len(a.A2A.Skills)) + " security_schemes=" + itoa(len(a.A2A.SecuritySchemes))
		} else if a.OAuth != nil {
			ha.Info = "scopes=" + itoa(len(a.OAuth.ScopesSupported))
			if a.OAuth.RegistrationEndpoint != "" {
				ha.Info += " dynamic_registration"
			}
		}
		if a.TLS != nil {
			ha.TLS = a.TLS.Version + " · expires " + a.TLS.NotAfter
			if a.TLS.SelfSigned {
				ha.TLS += " · self-signed"
			}
		}
		data.Assets = append(data.Assets, ha)
	}
	if r.Diff != nil {
		hd := &htmlDiff{}
		for _, a := range r.Diff.Added {
			hd.Added = append(hd.Added, a.URL+" ("+a.Kind+")")
		}
		for _, a := range r.Diff.Removed {
			hd.Removed = append(hd.Removed, a.URL+" ("+a.Kind+")")
		}
		for _, ch := range r.Diff.Changed {
			hd.Changed = append(hd.Changed, ch.URL+": "+strings.Join(ch.Changes, "; "))
		}
		data.Diff = hd
	}
	var buf bytes.Buffer
	if err := htmlTemplate.Execute(&buf, data); err != nil {
		return "", err
	}
	return strings.TrimLeft(buf.String(), "\n"), nil
}
