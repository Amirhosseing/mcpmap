package probe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Amirhosseing/mcpmap/internal/discover"
	"github.com/Amirhosseing/mcpmap/internal/inventory"
	"github.com/Amirhosseing/mcpmap/internal/scope"
	"github.com/Amirhosseing/mcpmap/internal/version"
)

type limitError struct{ reason string }

func (e *limitError) Error() string { return e.reason }

// Prober performs safe, read-only, rate-limited probes of authorized candidates.
type Prober struct {
	sc        *scope.Scope
	audit     *Audit
	lim       *limiter
	client    *http.Client
	maxBytes  int64
	userAgent string
	now       func() time.Time
}

// guardedDial resolves the target and checks every resolved address against
// the scope's address policy before connecting. Hostnames are validated by
// name at the URL level, but a name in allowed_domains can resolve (or be
// rebound) to a link-local, metadata, loopback or private address; checking at
// dial time closes that gap for both direct requests and redirects.
func guardedDial(sc *scope.Scope, dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var ips []net.IP
		if ip := net.ParseIP(host); ip != nil {
			ips = []net.IP{ip}
		} else {
			resolved, rerr := net.DefaultResolver.LookupIPAddr(ctx, host)
			if rerr != nil {
				return nil, rerr
			}
			for _, a := range resolved {
				ips = append(ips, a.IP)
			}
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("host %q resolved to no addresses", host)
		}
		// Every resolved address must satisfy the scope before any connection is
		// attempted: a hostname that resolves to even one blocked address is refused.
		for _, ip := range ips {
			if err := sc.IPAllowed(ip); err != nil {
				return nil, fmt.Errorf("blocked address for %q: %w", host, err)
			}
		}
		var lastErr error
		for _, ip := range ips {
			conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
		}
		return nil, lastErr
	}
}

// NewProber builds a prober for an authorized scope.
func NewProber(sc *scope.Scope, audit *Audit, now func() time.Time) *Prober {
	if now == nil {
		now = time.Now
	}
	contact := "security"
	if len(sc.Authorization.Contacts) > 0 {
		contact = sc.Authorization.Contacts[0]
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy: nil,
		// Resolve and vet every dialled address against the scope so a hostname
		// cannot reach link-local/metadata/private addresses.
		DialContext: guardedDial(sc, dialer),
		// TLS verification is deliberately disabled for passive fingerprinting of
		// arbitrary in-scope endpoints (self-signed/expired certs must be observed,
		// not trusted). No credentials are ever sent.
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // #nosec G402 - observation only, no secrets sent
		ForceAttemptHTTP2: true,
		MaxIdleConns:      4,
		IdleConnTimeout:   10 * time.Second,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   time.Duration(sc.Limits.TimeoutSeconds) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("too many redirects")
			}
			if err := sc.URLAllowed(req.URL.String()); err != nil {
				return fmt.Errorf("redirect blocked: %w", err)
			}
			return nil
		},
	}
	return &Prober{
		sc:        sc,
		audit:     audit,
		lim:       newLimiter(sc.Limits),
		client:    client,
		maxBytes:  sc.Limits.MaxResponseBytes,
		userAgent: fmt.Sprintf("MCPMap/%s (authorized-security-research; contact: %s)", version.Version, contact),
		now:       now,
	}
}

// Probe inspects one candidate using only read-only requests.
func (p *Prober) Probe(ctx context.Context, c discover.Candidate) inventory.Asset {
	a := inventory.Asset{
		ID: inventory.AssetID(c.URL), URL: c.URL, Host: c.Host, IPs: append([]string(nil), c.IPs...),
		Scheme: c.Scheme, Port: c.Port, Path: c.Path, Kind: c.Kind, State: inventory.StateCandidate,
		Source: c.Source, ObservedAt: p.now().UTC().Format(time.RFC3339),
	}
	if a.Kind == "" || a.Kind == "auto" {
		a.Kind = inventory.KindUnknown
	}
	switch c.Kind {
	case inventory.KindMCP:
		p.probeMCP(ctx, c, &a)
	case inventory.KindA2A:
		p.probeA2A(ctx, c, &a)
	case inventory.KindOAuth:
		p.probeOAuth(ctx, c, &a)
	default:
		p.probeGeneric(ctx, c, &a)
	}
	if a.State == "" {
		a.State = inventory.StateCandidate
	}
	return a
}

func (p *Prober) setErr(a *inventory.Asset, err error) {
	var le *limitError
	if errors.As(err, &le) {
		a.State = inventory.StateBlocked
		a.Error = "budget: " + le.reason
		return
	}
	a.State = inventory.StateUnreachable
	a.Error = clip(err.Error(), 240)
}

func (p *Prober) do(ctx context.Context, method, rawurl string, body []byte, accept, contentType string) (*http.Response, []byte, error) {
	if err := p.sc.URLAllowed(rawurl); err != nil {
		return nil, nil, fmt.Errorf("scope violation blocked: %w", err)
	}
	u, err := url.Parse(rawurl)
	if err != nil {
		return nil, nil, err
	}
	host := strings.ToLower(u.Hostname())
	reason, err := p.lim.acquire(ctx, host)
	if err != nil {
		return nil, nil, err
	}
	if reason != "" {
		p.audit.Log(AuditEntry{Action: "skipped_limit", Method: method, URL: rawurl, Host: u.Host, Note: reason})
		return nil, nil, &limitError{reason: reason}
	}
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawurl, rdr)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", p.userAgent)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	start := time.Now()
	resp, err := p.client.Do(req)
	if err != nil {
		p.audit.Log(AuditEntry{Action: "http_error", Method: method, URL: rawurl, Host: u.Host, DurationMS: time.Since(start).Milliseconds(), Note: clip(err.Error(), 200)})
		return nil, nil, err
	}
	defer resp.Body.Close()
	max := p.maxBytes
	if max <= 0 {
		max = 65536
	}
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, max+1))
	note := ""
	if readErr != nil {
		note = "read error: " + clip(readErr.Error(), 160)
	}
	if int64(len(data)) > max {
		data = data[:max]
		if note != "" {
			note += "; "
		}
		note += "body truncated"
	}
	p.audit.Log(AuditEntry{
		Action: "http_request", Method: method, URL: rawurl, Host: u.Host,
		Status: resp.StatusCode, Bytes: int64(len(data)), DurationMS: time.Since(start).Milliseconds(), Note: note,
	})
	return resp, data, nil
}

func (p *Prober) applyHTTP(a *inventory.Asset, resp *http.Response, host string) {
	a.Status = resp.StatusCode
	if resp.StatusCode == 404 || resp.StatusCode == 410 {
		a.State = inventory.StateNotFound
	} else {
		a.State = inventory.StateReachable
	}
	a.Server = clip(resp.Header.Get("Server"), 160)
	headers := map[string]string{}
	for _, name := range []string{"Server", "X-Powered-By", "Content-Type", "WWW-Authenticate", "MCP-Protocol-Version", "OAuth-Protected-Resource"} {
		if v := resp.Header.Get(name); v != "" {
			headers[name] = clip(v, 240)
		}
	}
	if len(headers) > 0 {
		a.Headers = headers
	}
	if resp.TLS != nil {
		a.TLS = tlsInfo(resp.TLS, host, p.now())
	}
}

func tlsInfo(state *tls.ConnectionState, host string, now time.Time) *inventory.TLSInfo {
	if state == nil || len(state.PeerCertificates) == 0 {
		return nil
	}
	cert := state.PeerCertificates[0]
	sum := sha256.Sum256(cert.Raw)
	info := &inventory.TLSInfo{
		Version:       tlsVersionName(state.Version),
		Cipher:        tls.CipherSuiteName(state.CipherSuite),
		Subject:       cert.Subject.String(),
		Issuer:        cert.Issuer.String(),
		DNSNames:      append([]string(nil), cert.DNSNames...),
		NotBefore:     cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:      cert.NotAfter.UTC().Format(time.RFC3339),
		SHA256:        hex.EncodeToString(sum[:]),
		SelfSigned:    bytes.Equal(cert.RawSubject, cert.RawIssuer),
		Expired:       now.After(cert.NotAfter),
		HostnameValid: cert.VerifyHostname(host) == nil,
	}
	info.DaysUntilExpiry = int(cert.NotAfter.Sub(now).Hours() / 24)
	return info
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

var authSchemeRe = regexp.MustCompile(`(?i)\b(bearer|basic|digest|dpop|oauth|negotiate|apikey|api-key)\b`)

func parseAuthSchemes(header string) []string {
	if strings.TrimSpace(header) == "" {
		return nil
	}
	matches := authSchemeRe.FindAllString(header, -1)
	seen := map[string]bool{}
	var out []string
	for _, m := range matches {
		var s string
		switch strings.ToLower(m) {
		case "bearer":
			s = "Bearer"
		case "basic":
			s = "Basic"
		case "digest":
			s = "Digest"
		case "dpop":
			s = "DPoP"
		case "oauth":
			s = "OAuth"
		case "negotiate":
			s = "Negotiate"
		default:
			s = "ApiKey"
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func isAuthFailure(status int, header string) bool {
	return status == 401 || status == 403 || strings.TrimSpace(header) != ""
}

// ---- MCP ----

const (
	maxTools     = 200
	maxToolPages = 5
)

func (p *Prober) probeMCP(ctx context.Context, c discover.Candidate, a *inventory.Asset) {
	// transport: auto (default) tries Streamable HTTP first and falls back to
	// the legacy SSE handshake; "sse" uses legacy SSE only; "streamable" never
	// opens an SSE stream.
	transport := "auto"
	if p.sc != nil && p.sc.Transport != "" {
		transport = p.sc.Transport
	}
	if transport == scope.TransportSSE {
		p.probeMCPSigned(ctx, c, a)
		return
	}
	initReq := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"mcpmap","version":"` + version.Version + `"}}}`)
	resp, body, err := p.do(ctx, http.MethodPost, c.URL, initReq, "application/json, text/event-stream", "application/json")
	if err != nil {
		var le *limitError
		if errors.As(err, &le) {
			// Budget exhausted: do not spend more requests on an SSE fallback.
			p.setErr(a, err)
			return
		}
		if transport == "auto" {
			p.probeMCPSigned(ctx, c, a)
			return
		}
		p.setErr(a, err)
		return
	}
	if err != nil {
		p.setErr(a, err)
		return
	}
	p.applyHTTP(a, resp, c.Host)
	mcp := &inventory.MCPInfo{}
	if isAuthFailure(resp.StatusCode, resp.Header.Get("WWW-Authenticate")) {
		mcp.AuthRequired = true
		mcp.AuthSchemes = parseAuthSchemes(resp.Header.Get("WWW-Authenticate"))
		a.MCP = mcp
		a.Kind = inventory.KindMCP
		return
	}
	msg, ok := parseJSONRPC(body)
	if !ok {
		// A non-JSON-RPC response (HTML, plain 404, etc.) is not a Streamable
		// MCP endpoint. In auto mode, only a 404/405/406 on the first POST is
		// followed by a legacy SSE GET attempt; blocked redirects and auth
		// failures never trigger a second request. The SSE attempt touches the
		// same in-scope URL from the scope file, still budgeted and audited.
		redirected := resp.Request != nil && resp.Request.URL != nil && resp.Request.URL.String() != c.URL
		if transport == "auto" && !redirected && (resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotAcceptable) {
			prev := *a
			a.Status = 0
			a.State = ""
			p.probeMCPSigned(ctx, c, a)
			if a.Kind == inventory.KindUnknown {
				// The SSE fallback is not an SSE endpoint either: keep the
				// Streamable probe outcome instead of downgrading the asset.
				*a = prev
			}
			return
		}
		a.Kind = inventory.KindUnknown
		return
	}
	a.Kind = inventory.KindMCP
	if errObj := asMapAny(msg["error"]); errObj != nil {
		code := intFromAny(errObj["code"])
		text := strings.ToLower(strAny(errObj["message"]))
		if code == -32001 || strings.Contains(text, "auth") || strings.Contains(text, "unauthor") {
			mcp.AuthRequired = true
		}
		mcp.AuthSchemes = parseAuthSchemes(resp.Header.Get("WWW-Authenticate"))
		a.MCP = mcp
		return
	}
	result := asMapAny(msg["result"])
	if result == nil {
		a.MCP = mcp
		return
	}
	if si := asMapAny(result["serverInfo"]); si != nil {
		mcp.ServerName = clip(strAny(si["name"]), 120)
		mcp.ServerVersion = clip(strAny(si["version"]), 80)
	}
	mcp.ProtocolVersion = clip(strAny(result["protocolVersion"]), 80)
	if caps := asMapAny(result["capabilities"]); caps != nil {
		mcp.Capabilities = mapKeys(caps)
	}
	a.MCP = mcp

	// Read-only tools/list, following nextCursor within a bounded page count.
	// No tools/call is implemented anywhere in this codebase.
	var tools []inventory.Tool
	cursor := ""
	seenCursors := map[string]bool{}
	for page := 0; page < maxToolPages; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		toolsReq, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 2 + page, "method": "tools/list", "params": params})
		if err != nil {
			return
		}
		respPage, bodyPage, err := p.do(ctx, http.MethodPost, c.URL, toolsReq, "application/json, text/event-stream", "application/json")
		if err != nil {
			// Budget/network failure after initialize: keep server metadata, do not
			// claim tools are enumerable without authentication.
			return
		}
		if isAuthFailure(respPage.StatusCode, respPage.Header.Get("WWW-Authenticate")) {
			mcp.AuthRequired = true
			mcp.AuthSchemes = parseAuthSchemes(respPage.Header.Get("WWW-Authenticate"))
			a.MCP = mcp
			return
		}
		msgPage, okPage := parseJSONRPC(bodyPage)
		if !okPage {
			return
		}
		if errObj := asMapAny(msgPage["error"]); errObj != nil {
			code := intFromAny(errObj["code"])
			text := strings.ToLower(strAny(errObj["message"]))
			if code == -32001 || strings.Contains(text, "auth") || strings.Contains(text, "unauthor") {
				mcp.AuthRequired = true
			}
			a.MCP = mcp
			return
		}
		resPage := asMapAny(msgPage["result"])
		if resPage == nil {
			return
		}
		for _, item := range sliceAny(resPage["tools"]) {
			if len(tools) >= maxTools {
				break
			}
			tm := asMapAny(item)
			if tm == nil {
				continue
			}
			name := strings.TrimSpace(strAny(tm["name"]))
			if name == "" {
				continue
			}
			tool := inventory.Tool{Name: clip(name, 120), Description: clip(strAny(tm["description"]), 220)}
			if ann := asMapAny(tm["annotations"]); ann != nil {
				if v, ok := ann["readOnlyHint"].(bool); ok {
					vv := v
					tool.ReadOnlyHint = &vv
				}
				if v, ok := ann["destructiveHint"].(bool); ok {
					vv := v
					tool.DestructiveHint = &vv
				}
			}
			tools = append(tools, tool)
		}
		next := strings.TrimSpace(strAny(resPage["nextCursor"]))
		if next == "" || next == cursor || seenCursors[next] || len(tools) >= maxTools || page == maxToolPages-1 {
			break
		}
		seenCursors[next] = true
		cursor = next
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	mcp.Tools = tools
	mcp.Unauthenticated = true
	mcp.AuthRequired = false
	a.MCP = mcp
}

func parseJSONRPC(data []byte) (map[string]any, bool) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, false
	}
	var candidates [][]byte
	if trimmed[0] == '{' {
		candidates = append(candidates, trimmed)
	}
	for _, line := range bytes.Split(trimmed, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if bytes.HasPrefix(line, []byte("data:")) {
			payload := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
			if len(payload) > 0 && payload[0] == '{' {
				candidates = append(candidates, payload)
			}
		}
	}
	for _, cand := range candidates {
		var m map[string]any
		dec := json.NewDecoder(bytes.NewReader(cand))
		dec.UseNumber()
		if err := dec.Decode(&m); err != nil {
			continue
		}
		if _, ok := m["jsonrpc"]; ok {
			return m, true
		}
		if _, ok := m["result"]; ok {
			return m, true
		}
		if _, ok := m["error"]; ok {
			return m, true
		}
	}
	return nil, false
}

// ---- A2A ----

func (p *Prober) probeA2A(ctx context.Context, c discover.Candidate, a *inventory.Asset) {
	resp, body, err := p.do(ctx, http.MethodGet, c.URL, nil, "application/json", "")
	if err != nil {
		p.setErr(a, err)
		return
	}
	p.applyHTTP(a, resp, c.Host)
	if resp.StatusCode == 404 || resp.StatusCode == 410 {
		a.Kind = inventory.KindUnknown
		return
	}
	var card map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&card); err != nil {
		a.Kind = inventory.KindUnknown
		return
	}
	name := strings.TrimSpace(strAny(card["name"]))
	if name == "" && card["skills"] == nil && card["url"] == nil {
		a.Kind = inventory.KindUnknown
		return
	}
	info := &inventory.A2AInfo{
		Name:        clip(name, 160),
		Description: clip(strAny(card["description"]), 300),
		URL:         clip(strAny(card["url"]), 300),
		Version:     clip(strAny(card["version"]), 80),
	}
	for _, item := range sliceAny(card["skills"]) {
		if sm := asMapAny(item); sm != nil {
			if n := strings.TrimSpace(strAny(sm["name"])); n != "" {
				info.Skills = append(info.Skills, clip(n, 120))
			}
		} else if s := strings.TrimSpace(strAny(item)); s != "" {
			info.Skills = append(info.Skills, clip(s, 120))
		}
	}
	sort.Strings(info.Skills)
	if ss := asMapAny(card["securitySchemes"]); ss != nil {
		info.SecuritySchemes = mapKeys(ss)
	}
	for _, req := range sliceAny(card["security"]) {
		if rm := asMapAny(req); rm != nil {
			info.SecurityRequirements = append(info.SecurityRequirements, mapKeys(rm)...)
		}
	}
	info.SecurityRequirements = uniqueSortedStrings(info.SecurityRequirements)
	if caps := asMapAny(card["capabilities"]); caps != nil {
		info.Capabilities = mapKeys(caps)
	}
	a.A2A = info
	a.Kind = inventory.KindA2A
}

// ---- OAuth metadata ----

func (p *Prober) probeOAuth(ctx context.Context, c discover.Candidate, a *inventory.Asset) {
	resp, body, err := p.do(ctx, http.MethodGet, c.URL, nil, "application/json", "")
	if err != nil {
		p.setErr(a, err)
		return
	}
	p.applyHTTP(a, resp, c.Host)
	if resp.StatusCode == 404 || resp.StatusCode == 410 {
		a.Kind = inventory.KindUnknown
		return
	}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		a.Kind = inventory.KindUnknown
		return
	}
	known := []string{"issuer", "authorization_servers", "scopes_supported", "registration_endpoint", "bearer_methods_supported", "token_endpoint", "jwks_uri", "resource"}
	found := false
	for _, k := range known {
		if _, ok := doc[k]; ok {
			found = true
			break
		}
	}
	if !found {
		a.Kind = inventory.KindUnknown
		return
	}
	info := &inventory.OAuthInfo{
		Issuer:               clip(strAny(doc["issuer"]), 300),
		RegistrationEndpoint: clip(strAny(doc["registration_endpoint"]), 300),
		AuthorizationServers: stringListAny(doc["authorization_servers"]),
		ScopesSupported:      stringListAny(doc["scopes_supported"]),
		BearerMethods:        stringListAny(doc["bearer_methods_supported"]),
	}
	a.OAuth = info
	a.Kind = inventory.KindOAuth
}

// ---- generic ----

func (p *Prober) probeGeneric(ctx context.Context, c discover.Candidate, a *inventory.Asset) {
	resp, _, err := p.do(ctx, http.MethodGet, c.URL, nil, "application/json, text/html;q=0.9, */*;q=0.1", "")
	if err != nil {
		p.setErr(a, err)
		return
	}
	p.applyHTTP(a, resp, c.Host)
	a.Kind = inventory.KindUnknown
}

// ---- helpers ----

func asMapAny(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func sliceAny(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func strAny(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		if x {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

func intFromAny(v any) int {
	switch x := v.(type) {
	case json.Number:
		n, _ := x.Int64()
		return int(n)
	case float64:
		return int(x)
	case int:
		return x
	default:
		return 0
	}
}

func mapKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func stringListAny(v any) []string {
	switch x := v.(type) {
	case []any:
		var out []string
		for _, item := range x {
			if s := strings.TrimSpace(strAny(item)); s != "" {
				out = append(out, clip(s, 200))
			}
		}
		sort.Strings(out)
		return out
	case string:
		if strings.TrimSpace(x) == "" {
			return nil
		}
		return []string{clip(strings.TrimSpace(x), 200)}
	default:
		return nil
	}
}

func uniqueSortedStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func clip(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
