// Package importer parses offline, passive third-party export files (Shodan,
// Censys, certificate-transparency JSON) into neutral service records. It
// performs no network requests and makes no claims that an imported service is
// reachable or is an AI endpoint: imported records become candidate assets
// only, and are filtered through the authorization scope by the caller.
package importer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
)

const (
	// SourceShodan is the evidence source label for Shodan exports.
	SourceShodan = "shodan"
	// SourceCensys is the evidence source label for Censys exports.
	SourceCensys = "censys"
	// SourceCTImport is the evidence source label for imported CT JSON.
	SourceCTImport = "ct-import"

	// MaxExportBytes bounds how much of an export file is read.
	MaxExportBytes = 16 << 20
	// MaxRecords bounds how many service/host records are processed per file.
	MaxRecords = 20000
	// MaxNamesPerRecord bounds hostnames taken from one record.
	MaxNamesPerRecord = 64
	// MaxNameLength bounds a single hostname.
	MaxNameLength = 253
)

// ErrTooLarge is returned when an export exceeds MaxExportBytes.
var ErrTooLarge = errors.New("export file exceeds size limit")

// Service is one host/port observation parsed from a third-party export.
type Service struct {
	Host   string   `json:"host"`
	IPs    []string `json:"ips,omitempty"`
	Port   int      `json:"port"`
	Scheme string   `json:"scheme"`
	Path   string   `json:"path,omitempty"`
	Names  []string `json:"names,omitempty"`  // hostnames from TLS certificates, if any
	Source string   `json:"source,omitempty"` // "shodan" or "censys"
}

// Result is the parsed content of one export file.
type Result struct {
	Source   string    `json:"source"`
	Services []Service `json:"services"`
	Records  int       `json:"records"`
	Warnings []string  `json:"warnings,omitempty"`
}

// readBounded reads at most MaxExportBytes from path and fails if larger.
func readBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w (%s: limit %d bytes)", ErrTooLarge, path, maxBytes)
	}
	return data, nil
}

// ReadExport reads a bounded export file and parses it with the named parser
// ("shodan", "censys" or "ct").
func ReadExport(path, format string) (Result, error) {
	data, err := readBounded(path, MaxExportBytes)
	if err != nil {
		return Result{}, err
	}
	switch format {
	case SourceShodan:
		return ParseShodan(data)
	case SourceCensys:
		return ParseCensys(data)
	case "ct":
		return ParseCT(data)
	default:
		return Result{}, fmt.Errorf("unknown import format %q", format)
	}
}

// NormalizeName lowercases and validates a hostname from an export. Wildcards,
// IP literals, names with whitespace or invalid characters are rejected.
func NormalizeName(raw string) string {
	name := strings.ToLower(strings.TrimSpace(raw))
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > MaxNameLength {
		return ""
	}
	if strings.ContainsAny(name, "* /\\:@\t\r\n") {
		return ""
	}
	if strings.HasPrefix(name, ".") || strings.Contains(name, "..") || !strings.Contains(name, ".") {
		return ""
	}
	for _, r := range name {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '.' {
			return ""
		}
	}
	// Reject bare IPv4-looking names (all-numeric labels).
	allNumeric := true
	for _, label := range strings.Split(name, ".") {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return ""
		}
		for _, r := range label {
			if r < '0' || r > '9' {
				allNumeric = false
				break
			}
		}
	}
	if allNumeric {
		return ""
	}
	return name
}

// NormalizeIP parses an IP literal and returns its canonical string.
func NormalizeIP(raw string) string {
	raw = strings.Trim(strings.TrimSpace(raw), "[]")
	if raw == "" {
		return ""
	}
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String()
	}
	return ""
}

func normalizeNames(names []string, limit int) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range names {
		if len(out) >= limit {
			break
		}
		if nn := NormalizeName(n); nn != "" && !seen[nn] {
			seen[nn] = true
			out = append(out, nn)
		}
	}
	sort.Strings(out)
	return out
}

// decodeJSONValue decodes exactly one JSON value (no trailing garbage).
func decodeJSONValue(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("multiple JSON values in input")
		}
		return err
	}
	return nil
}

func asObject(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func asArray(v any) []any {
	if a, ok := v.([]any); ok {
		return a
	}
	return nil
}

func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	default:
		return ""
	}
}

func strList(v any) []string {
	var out []string
	switch x := v.(type) {
	case []any:
		for _, item := range x {
			if s := str(item); s != "" {
				out = append(out, s)
			}
		}
	case string:
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}

func intVal(v any) int {
	switch x := v.(type) {
	case json.Number:
		n, _ := x.Int64()
		return int(n)
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

func validPort(p int) bool { return p >= 1 && p <= 65535 }

func serviceScheme(port int, tlsSeen bool, serviceName string) string {
	if tlsSeen || port == 443 {
		return "https"
	}
	switch strings.ToLower(strings.TrimSpace(serviceName)) {
	case "https", "tls", "ssl", "https?":
		return "https"
	}
	return "http"
}

// ParseShodan parses Shodan export data. Accepted shapes:
//   - the search/export JSON object {"matches":[{...}]} (extra keys allowed);
//   - a bare JSON array of match objects;
//   - newline-delimited JSON objects (one banner per line).
//
// Each match contributes hostnames (or the IP literal when no hostname is
// present) at its port; TLS certificate names under "ssl" are also recorded.
func ParseShodan(data []byte) (Result, error) {
	res := Result{Source: SourceShodan}
	records, err := extractRecords(data, "matches")
	if err != nil {
		return Result{}, fmt.Errorf("parse shodan export: %w", err)
	}
	if records == nil {
		return Result{}, fmt.Errorf("parse shodan export: unrecognized document (want an object with \"matches\", an array, or JSON lines)")
	}
	seen := map[string]bool{}
	for i, raw := range records {
		if i >= MaxRecords {
			res.Warnings = append(res.Warnings, fmt.Sprintf("shodan export truncated at %d records", MaxRecords))
			break
		}
		m := asObject(raw)
		if m == nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("shodan record %d is not an object; skipped", i+1))
			continue
		}
		res.Records++
		ip := NormalizeIP(str(m["ip_str"]))
		if ip == "" {
			ip = NormalizeIP(str(m["ip"]))
		}
		port := intVal(m["port"])
		if port == 0 {
			port = 443
		}
		if !validPort(port) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("shodan record %d has invalid port %d; skipped", i+1, port))
			continue
		}
		names := append(strList(m["hostnames"]), strList(m["domains"])...)
		tlsSeen := asObject(m["ssl"]) != nil
		if ssl := asObject(m["ssl"]); ssl != nil {
			names = append(names, strList(ssl["names"])...)
			if cert := asObject(ssl["cert"]); cert != nil {
				names = append(names, strList(cert["names"])...)
			}
			if cert := asObject(ssl["certificate"]); cert != nil {
				names = append(names, strList(cert["names"])...)
			}
		}
		path := ""
		if httpInfo := asObject(m["http"]); httpInfo != nil {
			path = str(httpInfo["path"])
		}
		names = normalizeNames(names, MaxNamesPerRecord)
		svc := Service{IPs: ipsOrNil(ip), Port: port, Scheme: serviceScheme(port, tlsSeen, str(m["product"])), Path: sanitizePath(path), Names: names, Source: SourceShodan}
		if len(names) > 0 {
			for _, n := range names {
				s := svc
				s.Host = n
				key := s.Scheme + "|" + s.Host + "|" + strconv.Itoa(s.Port) + "|" + s.Path
				if !seen[key] {
					seen[key] = true
					res.Services = append(res.Services, s)
				}
			}
		} else if ip != "" {
			svc.Host = ip
			key := svc.Scheme + "|" + svc.Host + "|" + strconv.Itoa(svc.Port) + "|" + svc.Path
			if !seen[key] {
				seen[key] = true
				res.Services = append(res.Services, svc)
			}
		} else {
			res.Warnings = append(res.Warnings, fmt.Sprintf("shodan record %d has neither hostnames nor an IP; skipped", i+1))
		}
	}
	sortServices(res.Services)
	return res, nil
}

// ParseCensys parses Censys export data. Accepted shapes:
//   - search results: {"result":{"hits":[{...}]}} or {"hits":[{...}]};
//   - host exports: {"results":[{...}]} or a bare JSON array of host objects;
//   - newline-delimited JSON host objects.
//
// Each hit/host contributes its IP, its names and every service port; TLS
// certificate names under services[].tls.certificates.leaf.names are recorded.
func ParseCensys(data []byte) (Result, error) {
	res := Result{Source: SourceCensys}
	records, err := extractRecords(data, "result.hits", "hits", "results")
	if err != nil {
		return Result{}, fmt.Errorf("parse censys export: %w", err)
	}
	if records == nil {
		return Result{}, fmt.Errorf("parse censys export: unrecognized document (want \"result.hits\", \"hits\", \"results\", an array, or JSON lines)")
	}
	seen := map[string]bool{}
	for i, raw := range records {
		if i >= MaxRecords {
			res.Warnings = append(res.Warnings, fmt.Sprintf("censys export truncated at %d records", MaxRecords))
			break
		}
		m := asObject(raw)
		if m == nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("censys record %d is not an object; skipped", i+1))
			continue
		}
		res.Records++
		ip := NormalizeIP(str(m["ip"]))
		names := append([]string{}, strList(m["name"])...)
		names = append(names, strList(m["names"])...)
		names = append(names, strList(m["hostnames"])...)
		services := asArray(m["services"])
		if len(services) == 0 {
			// Host without services: still record the host itself on port 443.
			services = []any{map[string]any{"port": json.Number("443")}}
		}
		for _, sraw := range services {
			sm := asObject(sraw)
			if sm == nil {
				continue
			}
			port := intVal(sm["port"])
			if !validPort(port) {
				res.Warnings = append(res.Warnings, fmt.Sprintf("censys record %d has invalid service port; skipped", i+1))
				continue
			}
			tlsSeen := asObject(sm["tls"]) != nil
			svcNames := append([]string{}, names...)
			if tlsObj := asObject(sm["tls"]); tlsObj != nil {
				if certs := asObject(tlsObj["certificates"]); certs != nil {
					if leaf := asObject(certs["leaf"]); leaf != nil {
						svcNames = append(svcNames, strList(leaf["names"])...)
						if subj := asObject(leaf["subject"]); subj != nil {
							svcNames = append(svcNames, strList(subj["common_name"])...)
						}
					}
				}
			}
			svcNames = normalizeNames(svcNames, MaxNamesPerRecord)
			scheme := serviceScheme(port, tlsSeen, str(sm["service_name"]))
			svc := Service{IPs: ipsOrNil(ip), Port: port, Scheme: scheme, Path: "/", Names: svcNames, Source: SourceCensys}
			if len(svcNames) > 0 {
				for _, n := range svcNames {
					s := svc
					s.Host = n
					key := s.Scheme + "|" + s.Host + "|" + strconv.Itoa(s.Port) + "|" + s.Path
					if !seen[key] {
						seen[key] = true
						res.Services = append(res.Services, s)
					}
				}
			} else if ip != "" {
				svc.Host = ip
				key := svc.Scheme + "|" + svc.Host + "|" + strconv.Itoa(svc.Port) + "|" + svc.Path
				if !seen[key] {
					seen[key] = true
					res.Services = append(res.Services, svc)
				}
			} else {
				res.Warnings = append(res.Warnings, fmt.Sprintf("censys record %d has neither names nor an IP; skipped", i+1))
			}
		}
	}
	sortServices(res.Services)
	return res, nil
}

// CTEntry is one certificate-transparency log entry accepted by ParseCT.
type CTEntry struct {
	Name      string   `json:"name"`
	DNSNames  []string `json:"dns_names,omitempty"`
	Issuer    string   `json:"issuer,omitempty"`
	NotBefore string   `json:"not_before,omitempty"`
	NotAfter  string   `json:"not_after,omitempty"`
}

// CTExport is the offline CT import document:
//
//	{"entries":[{"name":"mcp.example.com","issuer":"CN=Example CA","not_before":"...","not_after":"..."}]}
type CTExport struct {
	Entries []CTEntry `json:"entries"`
}

// ParseCT parses an offline certificate-transparency JSON export. Names are
// validated and deduplicated; entries are capped at MaxRecords and the whole
// document at MaxExportBytes (enforced by ReadExport).
func ParseCT(data []byte) (Result, error) {
	res := Result{Source: SourceCTImport}
	if len(data) > MaxExportBytes {
		return Result{}, fmt.Errorf("%w (limit %d bytes)", ErrTooLarge, MaxExportBytes)
	}
	var top map[string]json.RawMessage
	if err := decodeJSONValue(data, &top); err != nil {
		return Result{}, fmt.Errorf("parse ct json: %w", err)
	}
	rawEntries, ok := top["entries"]
	if !ok {
		return Result{}, fmt.Errorf("parse ct json: missing \"entries\" array")
	}
	for k := range top {
		if k != "entries" {
			return Result{}, fmt.Errorf("parse ct json: unexpected top-level field %q (want only \"entries\")", k)
		}
	}
	var entries []CTEntry
	if err := json.Unmarshal(rawEntries, &entries); err != nil {
		return Result{}, fmt.Errorf("parse ct json: entries: %w", err)
	}
	if entries == nil {
		return Result{}, fmt.Errorf("parse ct json: \"entries\" must be an array")
	}
	seen := map[string]bool{}
	for i, e := range entries {
		if i >= MaxRecords {
			res.Warnings = append(res.Warnings, fmt.Sprintf("ct json truncated at %d entries", MaxRecords))
			break
		}
		res.Records++
		names := append([]string{e.Name}, e.DNSNames...)
		for _, raw := range names {
			n := NormalizeName(raw)
			if n == "" || seen[n] {
				continue
			}
			seen[n] = true
			res.Services = append(res.Services, Service{Host: n, Port: 443, Scheme: "https", Path: "/", Source: SourceCTImport})
		}
	}
	sortServices(res.Services)
	return res, nil
}

func ipsOrNil(ip string) []string {
	if ip == "" {
		return nil
	}
	return []string{ip}
}

func sanitizePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || !strings.HasPrefix(p, "/") || len(p) > 256 || strings.ContainsAny(p, " \t\r\n#?") {
		return "/"
	}
	return p
}

func sortServices(svcs []Service) {
	sort.SliceStable(svcs, func(i, j int) bool {
		a, b := svcs[i], svcs[j]
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		if a.Scheme != b.Scheme {
			return a.Scheme < b.Scheme
		}
		return a.Path < b.Path
	})
}

// extractRecords returns the list of record objects from any of the supported
// top-level shapes. It returns (nil, nil) when the document is valid JSON but
// does not match any accepted shape, and an error for malformed JSON.
func extractRecords(data []byte, paths ...string) ([]any, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("empty document")
	}
	switch trimmed[0] {
	case '[':
		var arr []any
		if err := decodeJSONValue(trimmed, &arr); err != nil {
			return nil, err
		}
		return arr, nil
	case '{':
		// Try a single JSON object first.
		var obj map[string]any
		if err := decodeJSONValue(trimmed, &obj); err == nil {
			for _, p := range paths {
				if recs, ok := lookupRecords(obj, p); ok {
					return recs, nil
				}
			}
			// A single record object (for example one Shodan banner or one Censys host)?
			if looksLikeRecord(obj) {
				return []any{obj}, nil
			}
			return nil, nil
		}
		// Fall back to JSON lines: one object per non-empty line.
		var out []any
		for i, line := range bytes.Split(trimmed, []byte("\n")) {
			line = bytes.TrimSpace(line)
			if len(line) == 0 {
				continue
			}
			var obj map[string]any
			if err := decodeJSONValue(line, &obj); err != nil {
				return nil, fmt.Errorf("line %d: %w", i+1, err)
			}
			out = append(out, obj)
		}
		if len(out) == 0 {
			return nil, errors.New("empty document")
		}
		return out, nil
	default:
		return nil, errors.New("document is not a JSON object or array")
	}
}

func lookupRecords(obj map[string]any, path string) ([]any, bool) {
	parts := strings.Split(path, ".")
	var cur any = obj
	for _, p := range parts {
		m := asObject(cur)
		if m == nil {
			return nil, false
		}
		next, ok := m[p]
		if !ok {
			return nil, false
		}
		cur = next
	}
	arr, ok := cur.([]any)
	return arr, ok
}

func looksLikeRecord(obj map[string]any) bool {
	if _, ok := obj["ip_str"]; ok {
		return true
	}
	if _, ok := obj["port"]; ok {
		return true
	}
	if _, ok := obj["ip"]; ok {
		if _, hasSvc := obj["services"]; hasSvc {
			return true
		}
	}
	return false
}
