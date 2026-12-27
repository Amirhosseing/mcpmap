package importer

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseShodanMatches(t *testing.T) {
	data := `{
  "matches": [
    {"ip_str": "203.0.113.10", "port": 443, "hostnames": ["MCP.Demo.Test."], "product": "nginx",
     "ssl": {"cert": {"names": ["mcp.demo.test", "*.demo.test", "agent.demo.test"]}}},
    {"ip_str": "203.0.113.11", "port": 8080, "hostnames": [], "ssl": null},
    {"ip_str": "not-an-ip", "port": 443, "hostnames": ["bad host!"], "ssl": {"names": ["bad host!"]}},
    {"ip_str": "203.0.113.12", "port": 70000, "hostnames": ["too-port.demo.test"]},
    {"ip_str": "203.0.113.13", "port": 8443, "hostnames": ["mcp.demo.test", "mcp.demo.test"],
     "http": {"path": "/custom/mcp"}}
  ],
  "total": 5
}`
	res, err := ParseShodan([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if res.Source != SourceShodan || res.Records != 5 {
		t.Fatalf("source/records = %s/%d", res.Source, res.Records)
	}
	byKey := map[string]Service{}
	for _, s := range res.Services {
		byKey[s.Scheme+"://"+s.Host+":"+itoa(s.Port)+s.Path] = s
	}
	// First record: hostnames plus TLS names (wildcard dropped), deduped.
	for _, host := range []string{"mcp.demo.test", "agent.demo.test"} {
		s, ok := byKey["https://"+host+":443/"]
		if !ok {
			t.Errorf("missing service https://%s:443/ in %v", host, keys(byKey))
			continue
		}
		if len(s.IPs) != 1 || s.IPs[0] != "203.0.113.10" || s.Source != SourceShodan {
			t.Errorf("service %s = %+v", host, s)
		}
	}
	// No TLS evidence on port 8443 -> scheme stays http; the imported path is kept.
	if _, ok := byKey["http://mcp.demo.test:8443/custom/mcp"]; !ok {
		t.Errorf("custom path service missing: %v", keys(byKey))
	}
	// Second record: no hostnames -> IP literal, port 8080 non-TLS -> http.
	if s, ok := byKey["http://203.0.113.11:8080/"]; !ok || len(s.IPs) != 1 {
		t.Errorf("IP-only service missing: %v", keys(byKey))
	}
	// Third record: invalid hostnames and IP -> skipped with a warning.
	// Fourth record: invalid port -> skipped with a warning.
	if len(res.Warnings) < 2 {
		t.Errorf("expected warnings for invalid records, got %v", res.Warnings)
	}
	for _, s := range res.Services {
		if strings.Contains(s.Host, "*") || strings.Contains(s.Host, " ") || s.Port == 70000 {
			t.Errorf("invalid service leaked: %+v", s)
		}
	}
}

func TestParseShodanArrayAndJSONLines(t *testing.T) {
	arr := `[{"ip_str":"203.0.113.20","port":443,"hostnames":["a.demo.test"]},{"ip_str":"203.0.113.21","port":80,"hostnames":["b.demo.test"]}]`
	res, err := ParseShodan([]byte(arr))
	if err != nil || len(res.Services) != 2 || res.Records != 2 {
		t.Fatalf("array: res=%+v err=%v", res, err)
	}
	if res.Services[0].Host != "a.demo.test" || res.Services[0].Scheme != "https" {
		t.Errorf("array service[0] = %+v", res.Services[0])
	}
	if res.Services[1].Host != "b.demo.test" || res.Services[1].Scheme != "http" || res.Services[1].Port != 80 {
		t.Errorf("array service[1] = %+v", res.Services[1])
	}
	lines := `{"ip_str":"203.0.113.30","port":443,"hostnames":["c.demo.test"]}
{"ip_str":"203.0.113.31","port":443,"hostnames":["d.demo.test"],"ssl":{"cert":{"names":["e.demo.test"]}}}
`
	res, err = ParseShodan([]byte(lines))
	if err != nil || res.Records != 2 {
		t.Fatalf("jsonl: res=%+v err=%v", res, err)
	}
	hosts := map[string]bool{}
	for _, s := range res.Services {
		hosts[s.Host] = true
	}
	for _, h := range []string{"c.demo.test", "d.demo.test", "e.demo.test"} {
		if !hosts[h] {
			t.Errorf("jsonl missing host %s: %v", h, hosts)
		}
	}
}

func TestParseCensysShapes(t *testing.T) {
	search := `{
  "code": 200,
  "result": {
    "total": 2,
    "hits": [
      {"ip": "203.0.113.40", "name": "mcp.demo.test", "services": [
        {"port": 443, "service_name": "HTTPS", "tls": {"certificates": {"leaf": {"names": ["mcp.demo.test", "api.demo.test"]}}}},
        {"port": 8080, "service_name": "HTTP", "tls": null}
      ]},
      {"ip": "203.0.113.41", "names": ["agent.demo.test"], "services": [
        {"port": 443, "tls": {"certificates": {"leaf": {"names": ["*.demo.test"]}}}}
      ]}
    ]
  }
}`
	res, err := ParseCensys([]byte(search))
	if err != nil {
		t.Fatal(err)
	}
	if res.Source != SourceCensys || res.Records != 2 {
		t.Fatalf("source/records = %s/%d", res.Source, res.Records)
	}
	got := map[string]Service{}
	for _, s := range res.Services {
		got[s.Scheme+"://"+s.Host+":"+itoa(s.Port)+s.Path] = s
	}
	for _, key := range []string{"https://mcp.demo.test:443/", "https://api.demo.test:443/", "http://mcp.demo.test:8080/", "https://agent.demo.test:443/"} {
		if _, ok := got[key]; !ok {
			t.Errorf("missing %s in %v", key, keys(got))
		}
	}
	if s := got["https://mcp.demo.test:443/"]; len(s.IPs) != 1 || s.IPs[0] != "203.0.113.40" || s.Source != SourceCensys {
		t.Errorf("service = %+v", s)
	}
	if len(got) != 4 {
		t.Errorf("services = %d, want 4 (wildcard dropped): %v", len(got), keys(got))
	}

	// Host export shape: {"results":[...]} with top-level names and no services.
	hosts := `{"results":[{"ip":"203.0.113.42","name":"host.demo.test","services":[]},{"ip":"203.0.113.43","services":[{"port":443}]}]}`
	res, err = ParseCensys([]byte(hosts))
	if err != nil || res.Records != 2 || len(res.Services) != 2 {
		t.Fatalf("hosts shape: res=%+v err=%v", res, err)
	}
	// Bare array + JSON lines.
	if res, err = ParseCensys([]byte(`[{"ip":"203.0.113.44","name":"x.demo.test","services":[{"port":443}]}]`)); err != nil || len(res.Services) != 1 {
		t.Fatalf("array shape: res=%+v err=%v", res, err)
	}
	if res, err = ParseCensys([]byte("{\"ip\":\"203.0.113.45\",\"name\":\"y.demo.test\",\"services\":[{\"port\":443}]}\n{\"ip\":\"203.0.113.46\",\"name\":\"z.demo.test\",\"services\":[{\"port\":8443}]}\n")); err != nil || res.Records != 2 || len(res.Services) != 2 {
		t.Fatalf("jsonl shape: res=%+v err=%v", res, err)
	}
}

func TestParseInvalidDocuments(t *testing.T) {
	bad := []string{
		``,
		`not json`,
		`{"unrelated": true}`,
		`{"matches": "not-an-array"}`,
		`{"matches": [`,
		`{"result": {"hits": {}}}`,
		`[1,2,3]` + "\n" + `{bad}`,
	}
	for _, doc := range bad {
		if _, err := ParseShodan([]byte(doc)); err == nil {
			t.Errorf("shodan accepted invalid document %q", doc)
		}
		if _, err := ParseCensys([]byte(doc)); err == nil {
			t.Errorf("censys accepted invalid document %q", doc)
		}
	}
	// Records that are not objects are skipped with warnings rather than failing.
	res, err := ParseShodan([]byte(`{"matches":[1,"x",null]}`))
	if err != nil || res.Records != 0 || len(res.Services) != 0 || len(res.Warnings) != 3 {
		t.Errorf("non-object records: res=%+v err=%v", res, err)
	}
}

func TestParseCTExport(t *testing.T) {
	doc := `{"entries":[
	  {"name":"mcp.demo.test","issuer":"CN=Demo CA","not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"},
	  {"name":"MCP.demo.test.","issuer":"CN=Demo CA"},
	  {"name":"*.demo.test"},
	  {"name":"evil.example","dns_names":["agent.demo.test","mcp.demo.test"]},
	  {"name":"203.0.113.5"},
	  {"name":"bad name"}
	]}`
	res, err := ParseCT([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if res.Source != SourceCTImport || res.Records != 6 {
		t.Fatalf("source/records = %s/%d", res.Source, res.Records)
	}
	names := map[string]bool{}
	for _, s := range res.Services {
		names[s.Host] = true
		if s.Port != 443 || s.Scheme != "https" {
			t.Errorf("ct service = %+v", s)
		}
	}
	for _, want := range []string{"mcp.demo.test", "evil.example", "agent.demo.test"} {
		if !names[want] {
			t.Errorf("ct names missing %s: %v", want, names)
		}
	}
	if len(names) != 3 {
		t.Errorf("ct names = %v, want 3 unique valid names", names)
	}
	for _, bad := range []string{`[]`, `{}`, `{"entries":null}`, `{"entries":[],"extra":1}`, `{"entries":[{"name":5}]}`, `{"entries":{}}`, `nope`} {
		if _, err := ParseCT([]byte(bad)); err == nil {
			t.Errorf("ct accepted invalid document %q", bad)
		}
	}
	// Empty entries is valid and yields nothing.
	if res, err := ParseCT([]byte(`{"entries":[]}`)); err != nil || len(res.Services) != 0 {
		t.Errorf("empty ct entries: res=%+v err=%v", res, err)
	}
}

func TestReadExportBoundedAndErrors(t *testing.T) {
	p := writeTemp(t, "shodan.json", `{"matches":[{"ip_str":"203.0.113.1","port":443,"hostnames":["a.demo.test"]}]}`)
	res, err := ReadExport(p, SourceShodan)
	if err != nil || len(res.Services) != 1 {
		t.Fatalf("ReadExport = %+v, %v", res, err)
	}
	if _, err := ReadExport(filepath.Join(t.TempDir(), "missing.json"), SourceShodan); err == nil {
		t.Error("missing file should fail")
	}
	if _, err := ReadExport(p, "bogus"); err == nil {
		t.Error("unknown format should fail")
	}
	// Oversized export: create a file larger than MaxExportBytes (sparse write).
	big := filepath.Join(t.TempDir(), "big.json")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxExportBytes + 10); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := ReadExport(big, SourceShodan); !errors.Is(err, ErrTooLarge) {
		t.Errorf("oversized export err = %v, want ErrTooLarge", err)
	}
}

func TestNormalizeHelpersAndBounds(t *testing.T) {
	names := []struct{ in, want string }{
		{"MCP.Demo.Test.", "mcp.demo.test"},
		{"a-b.demo.test", "a-b.demo.test"},
		{"*.demo.test", ""},
		{"demo.test", "demo.test"},
		{"localhost", ""},
		{"203.0.113.1", ""},
		{"a..demo.test", ""},
		{"-a.demo.test", ""},
		{"a b.demo.test", ""},
		{strings.Repeat("a", 260) + ".test", ""},
	}
	for _, tc := range names {
		if got := NormalizeName(tc.in); got != tc.want {
			t.Errorf("NormalizeName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if got := NormalizeIP(" [203.0.113.9] "); got != "203.0.113.9" {
		t.Errorf("NormalizeIP = %q", got)
	}
	if got := NormalizeIP("nope"); got != "" {
		t.Errorf("NormalizeIP(nope) = %q", got)
	}
	// Per-record name cap.
	var many []string
	for i := 0; i < MaxNamesPerRecord+20; i++ {
		many = append(many, "h"+itoa(i)+".demo.test")
	}
	svcs := normalizeNames(many, MaxNamesPerRecord)
	if len(svcs) != MaxNamesPerRecord {
		t.Errorf("normalizeNames cap = %d, want %d", len(svcs), MaxNamesPerRecord)
	}
	// Record cap: a document with MaxRecords+5 entries is truncated with a warning.
	var b strings.Builder
	b.WriteString(`{"matches":[`)
	for i := 0; i < MaxRecords+5; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"ip_str":"203.0.113.1","port":443,"hostnames":["h` + itoa(i%50) + `.demo.test"]}`)
	}
	b.WriteString(`]}`)
	res, err := ParseShodan([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if res.Records != MaxRecords {
		t.Errorf("records = %d, want cap %d", res.Records, MaxRecords)
	}
	if len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "truncated") {
		t.Errorf("expected truncation warning, got %v", res.Warnings)
	}
}

func keys(m map[string]Service) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
