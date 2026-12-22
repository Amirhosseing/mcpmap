package probe

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Amirhosseing/mcpmap/internal/discover"
	"github.com/Amirhosseing/mcpmap/internal/inventory"
	"github.com/Amirhosseing/mcpmap/internal/version"
)

// legacy SSE transport constants: the server holds a GET event stream and
// announces a POST message endpoint; JSON-RPC requests are POSTed there and
// responses arrive on the stream as "event: message" / "data: {...}".
const (
	maxSSEEventBytes = 256 * 1024
	sseHandshakeWait = 4 * time.Second
)

type sseStream struct {
	resp    *http.Response
	cancel  context.CancelFunc
	scanner *bufio.Scanner
}

func (s *sseStream) close() {
	if s == nil || s.resp == nil {
		return
	}
	if s.cancel != nil {
		s.cancel()
	}
	_ = s.resp.Body.Close()
}

// nextEventRaw reads the next SSE event payload regardless of event name
// (used for the endpoint announcement).
func (s *sseStream) nextEventRaw() ([]byte, bool) {
	var data []string
	for s.scanner.Scan() {
		line := strings.TrimRight(s.scanner.Text(), "\r")
		if line == "" {
			if len(data) == 0 {
				continue
			}
			payload := strings.TrimSpace(strings.Join(data, "\n"))
			data = nil
			if payload != "" {
				return []byte(payload), true
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			data = append(data, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	if len(data) > 0 {
		if payload := strings.TrimSpace(strings.Join(data, "\n")); payload != "" {
			return []byte(payload), true
		}
	}
	return nil, false
}

// nextMessage reads stream events until a JSON-RPC message payload is seen or
// the stream ends. Non-message events are skipped.
func (s *sseStream) nextMessage() ([]byte, bool) {
	var event string
	var data []string
	flush := func() ([]byte, bool) {
		payload := strings.TrimSpace(strings.Join(data, "\n"))
		ev := strings.ToLower(strings.TrimSpace(event))
		event, data = "", nil
		if payload == "" || (ev != "" && ev != "message") {
			return nil, false
		}
		return []byte(payload), true
	}
	for s.scanner.Scan() {
		line := strings.TrimRight(s.scanner.Text(), "\r")
		if line == "" {
			if b, ok := flush(); ok {
				return b, true
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "event:") {
			event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			continue
		}
		if strings.HasPrefix(line, "data:") {
			data = append(data, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	if b, ok := flush(); ok {
		return b, true
	}
	return nil, false
}

// openSSE opens a GET event stream. Errors (scope/budget/network) are returned
// to the caller so they can be recorded on the asset.
func (p *Prober) openSSE(ctx context.Context, rawurl string) (*sseStream, error) {
	if err := p.sc.URLAllowed(rawurl); err != nil {
		return nil, err
	}
	u, err := url.Parse(rawurl)
	if err != nil {
		return nil, err
	}
	host := strings.ToLower(u.Hostname())
	reason, err := p.lim.acquire(ctx, host)
	if err != nil {
		return nil, err
	}
	if reason != "" {
		p.audit.Log(AuditEntry{Action: "skipped_limit", Method: http.MethodGet, URL: rawurl, Host: u.Host, Note: reason})
		return nil, &limitError{reason: reason}
	}
	streamCtx, cancel := context.WithCancel(ctx)
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, rawurl, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("User-Agent", p.userAgent)
	req.Header.Set("Accept", "text/event-stream")
	start := time.Now()
	// The shared client carries an overall request timeout (TimeoutSeconds)
	// that also aborts streamed bodies. For the SSE GET, use a transport clone
	// whose response-header timeout enforces the same bound while allowing the
	// event stream to stay open during the (separately bounded) handshake.
	var sseClient *http.Client
	if tr, ok := p.client.Transport.(*http.Transport); ok {
		cloned := tr.Clone()
		cloned.ResponseHeaderTimeout = time.Duration(p.sc.Limits.TimeoutSeconds) * time.Second
		sseClient = &http.Client{Transport: cloned, CheckRedirect: p.client.CheckRedirect}
	} else {
		sseClient = p.client
	}
	resp, err := sseClient.Do(req)
	if err != nil {
		cancel()
		p.audit.Log(AuditEntry{Action: "http_error", Method: http.MethodGet, URL: rawurl, Host: u.Host, DurationMS: time.Since(start).Milliseconds(), Note: clip(err.Error(), 200)})
		return nil, err
	}
	p.audit.Log(AuditEntry{Action: "http_request", Method: http.MethodGet, URL: rawurl, Host: u.Host, Status: resp.StatusCode, DurationMS: time.Since(start).Milliseconds(), Note: "sse stream"})
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 16*1024), maxSSEEventBytes)
	// Cancelling streamCtx unbinds and closes the response body, which unblocks
	// a pending scanner read.
	stop := context.AfterFunc(streamCtx, func() { _ = resp.Body.Close() })
	_ = stop
	return &sseStream{resp: resp, cancel: cancel, scanner: sc}, nil
}

// probeMCPSigned uses the legacy HTTP+SSE transport: GET the stream, read the
// endpoint event, POST initialize, read the response, then POST tools/list.
func (p *Prober) probeMCPSigned(ctx context.Context, c discover.Candidate, a *inventory.Asset) {
	stream, err := p.openSSE(ctx, c.URL)
	if err != nil {
		p.setErr(a, err)
		if strings.Contains(err.Error(), "scope") || strings.Contains(err.Error(), "redirect blocked") {
			a.Kind = inventory.KindMCP
		}
		return
	}
	defer stream.close()
	p.applyHTTP(a, stream.resp, c.Host)
	mcp := &inventory.MCPInfo{}
	if isAuthFailure(stream.resp.StatusCode, stream.resp.Header.Get("WWW-Authenticate")) {
		mcp.AuthRequired = true
		mcp.AuthSchemes = parseAuthSchemes(stream.resp.Header.Get("WWW-Authenticate"))
		a.MCP = mcp
		a.Kind = inventory.KindMCP
		return
	}
	ct := strings.ToLower(stream.resp.Header.Get("Content-Type"))
	if !strings.HasPrefix(strings.TrimSpace(ct), "text/event-stream") {
		// Not an SSE endpoint; not an MCP transport.
		a.Kind = inventory.KindUnknown
		return
	}
	a.Kind = inventory.KindMCP
	// Bound the whole handshake (endpoint discovery, initialize, tools/list)
	// by the scope's request timeout so a silent or endless stream cannot hang
	// the probe.
	dctx, dcancel := context.WithTimeout(ctx, time.Duration(p.sc.Limits.TimeoutSeconds)*time.Second)
	defer dcancel()
	go func() {
		<-dctx.Done()
		stream.close()
	}()
	endpoint := ""
	for {
		// Legacy SSE announces a relative message endpoint on the stream, either
		// as a JSON object {"endpoint":"/messages"} or a plain-text path.
		raw, ok := stream.nextEventRaw()
		if !ok {
			break
		}
		rawText := strings.TrimSpace(string(raw))
		var msg map[string]any
		if json.Unmarshal([]byte(rawText), &msg) == nil {
			if ep := strings.TrimSpace(strAny(msg["endpoint"])); ep != "" {
				endpoint = ep
				break
			}
			continue
		}
		if strings.HasPrefix(rawText, "/") || strings.HasPrefix(rawText, "http://") || strings.HasPrefix(rawText, "https://") {
			endpoint = rawText
			break
		}
	}
	if endpoint == "" {
		a.MCP = mcp
		return
	}
	base, err := url.Parse(c.URL)
	if err != nil {
		a.MCP = mcp
		return
	}
	ref, err := url.Parse(endpoint)
	if err != nil {
		a.MCP = mcp
		return
	}
	postURL := base.ResolveReference(ref).String()
	// The announced endpoint is server-controlled: enforce the same scope,
	// http(s)-only, no-userinfo and same-origin rules as every other request.
	if err := p.sc.URLAllowed(postURL); err != nil {
		a.MCP = mcp
		return
	}
	if pu, err := url.Parse(postURL); err != nil || pu.Scheme != base.Scheme || !strings.EqualFold(pu.Host, base.Host) {
		a.MCP = mcp
		return
	}

	sendAndRead := func(reqBody []byte) (map[string]any, bool) {
		resp, body, err := p.do(dctx, http.MethodPost, postURL, reqBody, "application/json, text/event-stream", "application/json")
		if err != nil {
			return nil, false
		}
		if isAuthFailure(resp.StatusCode, resp.Header.Get("WWW-Authenticate")) {
			mcp.AuthRequired = true
			mcp.AuthSchemes = parseAuthSchemes(resp.Header.Get("WWW-Authenticate"))
			return nil, false
		}
		if msg, ok := parseJSONRPC(body); ok {
			return msg, true
		}
		for {
			// Read the response from the SSE stream, bounded by dctx (a watcher
			// above closes the stream when dctx expires).
			payload, ok := stream.nextMessage()
			if !ok {
				return nil, false
			}
			var msg map[string]any
			if json.Unmarshal(payload, &msg) != nil {
				continue
			}
			// Match the response by JSON-RPC id when present.
			if id, ok := msg["id"]; ok && id != nil {
				return msg, true
			}
		}
	}

	initReq := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"mcpmap","version":"` + version.Version + `"}}}`)
	msg, ok := sendAndRead(initReq)
	a.MCP = mcp
	if !ok {
		return
	}
	if errObj := asMapAny(msg["error"]); errObj != nil {
		code := intFromAny(errObj["code"])
		text := strings.ToLower(strAny(errObj["message"]))
		if code == -32001 || strings.Contains(text, "auth") || strings.Contains(text, "unauthor") {
			mcp.AuthRequired = true
		}
		return
	}
	result := asMapAny(msg["result"])
	if result == nil {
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
	// notifications/initialized (best effort; no response expected).
	_, _, _ = p.do(ctx, http.MethodPost, postURL, []byte(`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`), "application/json", "application/json")

	// Read-only tools/list with bounded cursor pagination. No tools/call.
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
		msgPage, okPage := sendAndRead(toolsReq)
		if !okPage {
			return
		}
		if errObj := asMapAny(msgPage["error"]); errObj != nil {
			code := intFromAny(errObj["code"])
			text := strings.ToLower(strAny(errObj["message"]))
			if code == -32001 || strings.Contains(text, "auth") || strings.Contains(text, "unauthor") {
				mcp.AuthRequired = true
			}
			return
		}
		resPage := asMapAny(msgPage["result"])
		if resPage == nil {
			return
		}
		tools = append(tools, parseToolList(sliceAny(resPage["tools"]), len(tools))...)
		sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
		next := strings.TrimSpace(strAny(resPage["nextCursor"]))
		if next == "" || next == cursor || seenCursors[next] || len(tools) >= maxTools || page == maxToolPages-1 {
			break
		}
		seenCursors[next] = true
		cursor = next
	}
	mcp.Tools = tools
	mcp.Unauthenticated = true
	mcp.AuthRequired = false
}

func parseToolList(items []any, existing int) []inventory.Tool {
	var tools []inventory.Tool
	for _, item := range items {
		if existing+len(tools) >= maxTools {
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
	return tools
}
