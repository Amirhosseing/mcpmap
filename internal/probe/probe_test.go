package probe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Amirhosseing/mcpmap/internal/discover"
	"github.com/Amirhosseing/mcpmap/internal/inventory"
	"github.com/Amirhosseing/mcpmap/internal/scope"
)

func testScope(t *testing.T, endpoints []scope.Endpoint, rps float64, perHost, total int) *scope.Scope {
	t.Helper()
	sc := scope.DefaultScope()
	sc.Engagement = "TEST"
	sc.Authorization = scope.Authorization{Accepted: true, AuthorizedBy: "Test Lead", ValidUntil: "2099-01-01", Contacts: []string{"test@localhost"}}
	sc.AllowedDomains = nil
	sc.AllowedCIDRs = []string{"127.0.0.0/8"}
	sc.AllowPrivateAddresses = true
	sc.ActiveProbing = true
	sc.Limits = scope.Limits{RequestsPerSecond: rps, MaxRequestsPerHost: perHost, MaxTotalRequests: total, TimeoutSeconds: 5, MaxResponseBytes: 65536}
	sc.Passive = scope.Passive{CT: false, DNS: false, CTSource: "fixture"}
	sc.Endpoints = endpoints
	if err := sc.Validate(time.Now()); err != nil {
		t.Fatalf("scope validate: %v", err)
	}
	return &sc
}

func candidate(t *testing.T, rawurl, kind string) discover.Candidate {
	t.Helper()
	u, err := url.Parse(rawurl)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	host := u.Hostname()
	return discover.Candidate{URL: rawurl, Host: host, IPs: []string{host}, Scheme: u.Scheme, Port: port, Path: path, Kind: kind, Source: "explicit"}
}

func openTestAudit(t *testing.T, now time.Time) (*Audit, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := OpenAudit(p, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a, p
}

func TestProbeMCPUnauthenticated(t *testing.T) {
	var sawToolCall atomic.Bool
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
			sawToolCall.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("MCP-Protocol-Version", "2025-06-18")
		switch req.Method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{
				"protocolVersion": "2025-06-18", "serverInfo": map[string]any{"name": "demo", "version": "1.2.3"}, "capabilities": map[string]any{"tools": map[string]any{}},
			}})
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"tools": []any{
				map[string]any{"name": "run_shell", "description": "Execute shell", "annotations": map[string]any{"destructiveHint": true}},
				map[string]any{"name": "search_docs", "description": "Search docs", "annotations": map[string]any{"readOnlyHint": true}},
			}}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32601, "message": "not found"}})
		}
	}))
	defer srv.Close()
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	audit, auditPath := openTestAudit(t, now)
	sc := testScope(t, []scope.Endpoint{{URL: srv.URL + "/mcp", Kind: "mcp"}}, 1000, 10, 10)
	p := NewProber(sc, audit, func() time.Time { return now })
	a := p.Probe(context.Background(), candidate(t, srv.URL+"/mcp", inventory.KindMCP))
	if a.Kind != inventory.KindMCP || a.State != inventory.StateReachable || a.Status != 200 {
		t.Fatalf("asset = %+v", a)
	}
	if a.MCP == nil || a.MCP.ServerName != "demo" || a.MCP.ServerVersion != "1.2.3" || a.MCP.ProtocolVersion != "2025-06-18" || !a.MCP.Unauthenticated || a.MCP.AuthRequired {
		t.Fatalf("MCP info = %+v", a.MCP)
	}
	if len(a.MCP.Tools) != 2 || a.MCP.Tools[0].Name != "run_shell" || a.MCP.Tools[0].DestructiveHint == nil || !*a.MCP.Tools[0].DestructiveHint || a.MCP.Tools[1].ReadOnlyHint == nil || !*a.MCP.Tools[1].ReadOnlyHint {
		t.Errorf("tools = %+v", a.MCP.Tools)
	}
	if a.Server != "" && a.Headers["MCP-Protocol-Version"] != "2025-06-18" {
		t.Errorf("headers = %+v", a.Headers)
	}
	if sawToolCall.Load() {
		t.Fatal("prober called an MCP tool; tools/call must never be sent")
	}
	if audit.Requests() != 2 {
		t.Errorf("audit requests = %d, want 2", audit.Requests())
	}
	data, _ := os.ReadFile(auditPath)
	if strings.Count(strings.TrimSpace(string(data)), "\n")+1 != 2 || !strings.Contains(string(data), `"action":"http_request"`) {
		t.Errorf("audit log content unexpected: %s", data)
	}
}

func TestProbeMCPAuthAnd404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mcp" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="mcp"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	audit, _ := openTestAudit(t, now)
	sc := testScope(t, []scope.Endpoint{{URL: srv.URL + "/mcp", Kind: "mcp"}, {URL: srv.URL + "/missing/mcp", Kind: "mcp"}}, 1000, 10, 10)
	p := NewProber(sc, audit, func() time.Time { return now })
	a := p.Probe(context.Background(), candidate(t, srv.URL+"/mcp", inventory.KindMCP))
	if a.MCP == nil || !a.MCP.AuthRequired || a.MCP.Unauthenticated || len(a.MCP.AuthSchemes) != 1 || a.MCP.AuthSchemes[0] != "Bearer" {
		t.Errorf("auth asset = %+v, mcp=%+v", a, a.MCP)
	}
	if a.State != inventory.StateReachable || a.Status != 401 {
		t.Errorf("auth asset state/status = %s/%d", a.State, a.Status)
	}
	missing := p.Probe(context.Background(), candidate(t, srv.URL+"/missing/mcp", inventory.KindMCP))
	if missing.Kind != inventory.KindUnknown || missing.State != inventory.StateNotFound || missing.MCP != nil {
		t.Errorf("404 asset = %+v", missing)
	}
}

func TestProbeA2AAndOAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/agent-card.json":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "support-agent", "description": "d", "url": "https://agent.example.test", "version": "2.0",
				"skills":       []any{map[string]any{"name": "triage"}, map[string]any{"name": "summarize"}},
				"capabilities": map[string]any{"streaming": true},
			})
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": "https://auth.example.test", "authorization_servers": []any{"https://auth.example.test"},
				"scopes_supported": []any{"mcp:read"}, "registration_endpoint": "https://auth.example.test/register",
				"bearer_methods_supported": []any{"header"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	audit, _ := openTestAudit(t, now)
	sc := testScope(t, nil, 1000, 10, 10)
	p := NewProber(sc, audit, func() time.Time { return now })
	a := p.Probe(context.Background(), candidate(t, srv.URL+"/.well-known/agent-card.json", inventory.KindA2A))
	if a.Kind != inventory.KindA2A || a.A2A == nil || a.A2A.Name != "support-agent" || len(a.A2A.Skills) != 2 || len(a.A2A.SecuritySchemes) != 0 {
		t.Errorf("A2A asset = %+v, info=%+v", a, a.A2A)
	}
	o := p.Probe(context.Background(), candidate(t, srv.URL+"/.well-known/oauth-authorization-server", inventory.KindOAuth))
	if o.Kind != inventory.KindOAuth || o.OAuth == nil || o.OAuth.RegistrationEndpoint != "https://auth.example.test/register" || len(o.OAuth.ScopesSupported) != 1 {
		t.Errorf("OAuth asset = %+v, info=%+v", o, o.OAuth)
	}
}

func TestProbeTLSFingerprint(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="mcp"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer srv.Close()
	now := time.Now().UTC()
	audit, _ := openTestAudit(t, now)
	sc := testScope(t, nil, 1000, 10, 10)
	p := NewProber(sc, audit, func() time.Time { return now })
	a := p.Probe(context.Background(), candidate(t, srv.URL+"/mcp", inventory.KindMCP))
	if a.TLS == nil {
		t.Fatalf("TLS info missing: %+v", a)
	}
	if !a.TLS.SelfSigned || a.TLS.SHA256 == "" || a.TLS.Version == "" || a.TLS.Cipher == "" || a.TLS.NotAfter == "" {
		t.Errorf("TLS info = %+v", a.TLS)
	}
	if !a.TLS.HostnameValid {
		t.Errorf("httptest cert should be valid for 127.0.0.1: %+v", a.TLS)
	}
	if a.MCP == nil || !a.MCP.AuthRequired {
		t.Errorf("expected auth required over TLS: %+v", a.MCP)
	}
}

func TestProbeBudgetsAndAudit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"protocolVersion": "2025-06-18", "tools": []any{}}})
	}))
	defer srv.Close()
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	audit, auditPath := openTestAudit(t, now)
	// Only one request is allowed per host. initialize succeeds, tools/list is skipped.
	sc := testScope(t, nil, 1000, 1, 1)
	p := NewProber(sc, audit, func() time.Time { return now })
	a := p.Probe(context.Background(), candidate(t, srv.URL+"/mcp", inventory.KindMCP))
	if a.State != inventory.StateReachable || a.MCP == nil || a.MCP.Unauthenticated || len(a.MCP.Tools) != 0 {
		t.Errorf("budgeted asset = %+v, mcp=%+v", a, a.MCP)
	}
	if audit.Requests() != 1 || audit.Skipped() != 1 {
		t.Errorf("audit requests=%d skipped=%d, want 1/1", audit.Requests(), audit.Skipped())
	}
	data, _ := os.ReadFile(auditPath)
	if !strings.Contains(string(data), `"action":"skipped_limit"`) {
		t.Errorf("audit log missing skipped_limit: %s", data)
	}
	// Second candidate exhausts the total budget.
	b := p.Probe(context.Background(), candidate(t, srv.URL+"/mcp2", inventory.KindMCP))
	if b.State != inventory.StateBlocked || !strings.Contains(b.Error, "budget") {
		t.Errorf("blocked asset = %+v", b)
	}
}

func TestProbeScopeViolationAndRedirectBlocked(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer srv.Close()
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	audit, _ := openTestAudit(t, now)
	sc := testScope(t, nil, 1000, 10, 10)
	p := NewProber(sc, audit, func() time.Time { return now })
	// Direct candidate outside scope must be blocked before any request.
	bad := p.Probe(context.Background(), candidate(t, "http://169.254.169.254/latest/meta-data/", inventory.KindMCP))
	if bad.State != inventory.StateUnreachable || !strings.Contains(bad.Error, "scope") {
		t.Errorf("out-of-scope asset = %+v", bad)
	}
	if hits.Load() != 0 {
		t.Errorf("out-of-scope request was sent")
	}
	// Redirect to metadata must not be followed.
	red := p.Probe(context.Background(), candidate(t, srv.URL+"/mcp", inventory.KindMCP))
	if red.State != inventory.StateUnreachable || !strings.Contains(red.Error, "redirect blocked") {
		t.Errorf("redirect asset = %+v", red)
	}
	if hits.Load() != 1 {
		t.Errorf("redirect target was contacted; hits=%d", hits.Load())
	}
}

func TestParseAuthSchemes(t *testing.T) {
	got := parseAuthSchemes(`Bearer realm="x", DPoP algs="ES256"`)
	if len(got) != 2 || got[0] != "Bearer" || got[1] != "DPoP" {
		t.Errorf("schemes = %v", got)
	}
	if parseAuthSchemes("") != nil {
		t.Error("empty header should return nil")
	}
}
