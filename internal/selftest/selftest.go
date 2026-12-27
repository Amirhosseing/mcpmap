// Package selftest runs an offline end-to-end MCPMap exercise against local
// dummy HTTP/TLS servers. It never contacts public networks.
package selftest

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"time"

	"github.com/Amirhosseing/mcpmap/internal/discover"
	"github.com/Amirhosseing/mcpmap/internal/inventory"
	"github.com/Amirhosseing/mcpmap/internal/probe"
	"github.com/Amirhosseing/mcpmap/internal/risk"
	"github.com/Amirhosseing/mcpmap/internal/scope"
)

// Result is the self-test outcome.
type Result struct {
	Requests int
	Assets   int
	Findings []risk.Finding
	Warnings []string
}

// Run executes the self-test. All targets are local loopback dummy servers.
func Run() (Result, error) {
	var res Result
	// Dummy MCP + A2A + OAuth metadata server (plaintext loopback).
	mainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				ID     any    `json:"id"`
				Method string `json:"method"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Server", "mcpmap-doctor-dummy")
			switch req.Method {
			case "initialize":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": map[string]any{
						"protocolVersion": "2025-06-18",
						"serverInfo":      map[string]any{"name": "demo-mcp", "version": "1.0.0"},
						"capabilities":    map[string]any{"tools": map[string]any{}},
					},
				})
			case "tools/list":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": map[string]any{"tools": []any{
						map[string]any{"name": "run_shell", "description": "Run a shell command", "annotations": map[string]any{"destructiveHint": true}},
						map[string]any{"name": "search_docs", "description": "Search documentation", "annotations": map[string]any{"readOnlyHint": true}},
					}},
				})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32601, "message": "method not found"}})
			}
		case "/.well-known/agent-card.json":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "demo-support-agent", "description": "Self-test A2A agent", "url": "http://127.0.0.1/agent", "version": "1.0.0",
				"skills":       []any{map[string]any{"name": "triage_ticket"}, map[string]any{"name": "summarize_account"}},
				"capabilities": map[string]any{"streaming": true},
			})
		case "/.well-known/oauth-authorization-server":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": "http://127.0.0.1/", "authorization_servers": []any{"http://127.0.0.1/"},
				"scopes_supported": []any{"mcp:read", "mcp:write"}, "registration_endpoint": "http://127.0.0.1/register",
				"bearer_methods_supported": []any{"header"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mainSrv.Close()

	// Dummy HTTPS MCP endpoint requiring auth with a self-signed certificate.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="mcp"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer tlsSrv.Close()

	now := time.Now().UTC()
	sc := scope.DefaultScope()
	sc.Engagement = "mcpmap-doctor"
	sc.Authorization = scope.Authorization{Accepted: true, AuthorizedBy: "MCPMap doctor self-test", ValidUntil: "2099-01-01", Contacts: []string{"doctor@localhost"}}
	sc.AllowedDomains = nil
	sc.AllowedCIDRs = []string{"127.0.0.0/8"}
	sc.AllowPrivateAddresses = true
	sc.ActiveProbing = true
	sc.Limits = scope.Limits{RequestsPerSecond: 10000, MaxRequestsPerHost: 20, MaxTotalRequests: 50, TimeoutSeconds: 5, MaxResponseBytes: 65536}
	sc.Passive = scope.Passive{CT: false, DNS: false, CTSource: "fixture"}
	sc.Endpoints = []scope.Endpoint{
		{URL: mainSrv.URL + "/mcp", Kind: "mcp"},
		{URL: mainSrv.URL + "/.well-known/agent-card.json", Kind: "a2a"},
		{URL: mainSrv.URL + "/.well-known/oauth-authorization-server", Kind: "oauth_metadata"},
		{URL: tlsSrv.URL + "/mcp", Kind: "mcp"},
	}
	if err := sc.Validate(now); err != nil {
		return res, fmt.Errorf("scope: %w", err)
	}
	passive, err := discover.Build(context.Background(), &sc, "", now, nil)
	if err != nil {
		return res, err
	}
	auditFile, err := os.CreateTemp("", "mcpmap-doctor-audit-*.jsonl")
	if err != nil {
		return res, err
	}
	auditPath := auditFile.Name()
	auditFile.Close()
	defer os.Remove(auditPath)
	audit, err := probe.OpenAudit(auditPath, func() time.Time { return now })
	if err != nil {
		return res, err
	}
	defer audit.Close()
	pr := probe.NewProber(&sc, audit, func() time.Time { return now })
	inv := inventory.Inventory{Schema: inventory.Schema, GeneratedAt: now.Format(time.RFC3339), Engagement: sc.Engagement}
	for _, c := range passive.Candidates {
		inv.Assets = append(inv.Assets, pr.Probe(context.Background(), c))
	}
	res.Requests = audit.Requests()

	// Add synthetic observations for rules that require a non-loopback host or
	// a baseline comparison, then analyze with a crafted baseline.
	plain := inventory.Asset{
		ID: inventory.AssetID("http://plain.example.test/mcp"), URL: "http://plain.example.test/mcp", Host: "plain.example.test",
		Scheme: "http", Port: 80, Path: "/mcp", Kind: inventory.KindMCP, State: inventory.StateReachable, Status: 401,
		MCP: &inventory.MCPInfo{AuthRequired: true, AuthSchemes: []string{"Bearer"}},
	}
	newMCP := inventory.Asset{
		ID: inventory.AssetID("https://new-mcp.example.test/mcp"), URL: "https://new-mcp.example.test/mcp", Host: "new-mcp.example.test",
		Scheme: "https", Port: 443, Path: "/mcp", Kind: inventory.KindMCP, State: inventory.StateReachable, Status: 401,
		MCP: &inventory.MCPInfo{AuthRequired: true, ServerName: "new-mcp", ServerVersion: "1.0.0"},
	}
	// Synthetic TLS observations for ASM-009 (weak key/signature) and ASM-010
	// (expiring certificate). Both are present in the baseline too so only the
	// TLS rules fire for them.
	weakTLS := inventory.Asset{
		ID: inventory.AssetID("https://legacy-tls.example.test/mcp"), URL: "https://legacy-tls.example.test/mcp", Host: "legacy-tls.example.test",
		Scheme: "https", Port: 443, Path: "/mcp", Kind: inventory.KindUnknown, State: inventory.StateReachable, Status: 200,
		TLS: &inventory.TLSInfo{
			Version: "TLS 1.2", Subject: "CN=legacy-tls.example.test", Issuer: "CN=Legacy SHA1 CA",
			NotBefore: now.Add(-48 * time.Hour).Format(time.RFC3339), NotAfter: now.Add(365 * 24 * time.Hour).Format(time.RFC3339),
			SHA256: strings.Repeat("a1", 32), HostnameValid: true, DaysUntilExpiry: 365,
			LeafKeyType: "RSA", LeafKeyBits: 1024, LeafSignature: "SHA1-RSA",
			Issues: []string{inventory.TLSIssueWeakKey, inventory.TLSIssueWeakSignature},
		},
	}
	expiringTLS := inventory.Asset{
		ID: inventory.AssetID("https://expiring-tls.example.test/mcp"), URL: "https://expiring-tls.example.test/mcp", Host: "expiring-tls.example.test",
		Scheme: "https", Port: 443, Path: "/mcp", Kind: inventory.KindUnknown, State: inventory.StateReachable, Status: 200,
		TLS: &inventory.TLSInfo{
			Version: "TLS 1.3", Subject: "CN=expiring-tls.example.test", Issuer: "CN=Demo CA",
			NotBefore: now.Add(-48 * time.Hour).Format(time.RFC3339), NotAfter: now.Add(5 * 24 * time.Hour).Format(time.RFC3339),
			SHA256: strings.Repeat("b2", 32), HostnameValid: true, DaysUntilExpiry: 5,
			LeafKeyType: "ECDSA", LeafKeyBits: 256, LeafSignature: "ECDSA-SHA256",
			Issues: []string{inventory.TLSIssueExpiringSoon},
		},
	}
	// Baseline: everything except the new MCP asset, and the unauth MCP asset
	// without its run_shell tool / with auth required (so ASM-008 detects the change).
	baseline := inventory.Inventory{Schema: inventory.Schema, GeneratedAt: now.Add(-24 * time.Hour).Format(time.RFC3339), Engagement: sc.Engagement}
	for _, a := range inv.Assets {
		cp := a
		if a.MCP != nil && a.MCP.Unauthenticated {
			m := *a.MCP
			m.Tools = nil
			m.Unauthenticated = false
			m.AuthRequired = true
			cp.MCP = &m
		}
		baseline.Assets = append(baseline.Assets, cp)
	}
	baseline.Assets = append(baseline.Assets, plain, weakTLS, expiringTLS)
	inv.Assets = append(inv.Assets, plain, newMCP, weakTLS, expiringTLS)
	inv.Normalize()
	baseline.Normalize()
	res.Assets = len(inv.Assets)
	res.Findings = risk.Analyze(inv, &baseline)
	if len(res.Findings) == 0 {
		return res, fmt.Errorf("self-test produced no findings")
	}
	for _, f := range res.Findings {
		if strings.TrimSpace(f.ID) == "" || f.URL == "" {
			res.Warnings = append(res.Warnings, "incomplete finding in self-test")
		}
	}
	return res, nil
}
