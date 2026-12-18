package scope

import (
	"strings"
	"testing"
	"time"
)

func validScopeYAML(extra string) string {
	return `schema: mcpmap.scope/v1
engagement: TEST-2026
authorization:
  accepted: true
  authorized_by: Security Lead
  valid_until: "2099-01-01"
  contacts: [security@example.test]
allowed_domains: [example.test]
allowed_cidrs: ["203.0.113.0/24"]
active_probing: false
limits:
  requests_per_second: 2
  max_requests_per_host: 6
  max_total_requests: 20
  timeout_seconds: 3
  max_response_bytes: 4096
passive:
  ct: true
  dns: true
  ct_source: certspotter
` + extra
}

func TestParseValidAndGate(t *testing.T) {
	sc, err := Parse([]byte(validScopeYAML("endpoints:\n  - url: https://mcp.example.test/mcp\n    kind: mcp\nseeds: [example.test]\n")))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !sc.DomainInScope("mcp.example.test") || !sc.DomainInScope("EXAMPLE.TEST.") || sc.DomainInScope("example.test.evil.test") {
		t.Errorf("domain scope matching wrong")
	}
	if err := sc.URLAllowed("https://mcp.example.test/mcp"); err != nil {
		t.Errorf("URLAllowed valid: %v", err)
	}
	if err := sc.URLAllowed("https://other.test/mcp"); err == nil {
		t.Errorf("out-of-scope domain should fail")
	}
	if err := sc.HostAllowed("203.0.113.9"); err != nil {
		t.Errorf("allowed CIDR host failed: %v", err)
	}
	if err := sc.HostAllowed("203.0.114.1"); err == nil {
		t.Errorf("IP outside CIDR should fail")
	}
	if err := sc.URLAllowed("https://user:pass@mcp.example.test/mcp"); err == nil {
		t.Errorf("userinfo URL should fail")
	}
	if err := sc.URLAllowed("ftp://mcp.example.test/x"); err == nil {
		t.Errorf("non-http scheme should fail")
	}
}

func TestAuthorizationRequired(t *testing.T) {
	bad := strings.Replace(validScopeYAML(""), "accepted: true", "accepted: false", 1)
	if _, err := Parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), "authorization.accepted") {
		t.Errorf("accepted=false error = %v", err)
	}
	expired := strings.Replace(validScopeYAML(""), `valid_until: "2099-01-01"`, `valid_until: "2020-01-01"`, 1)
	if _, err := Parse([]byte(expired)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("expired scope error = %v", err)
	}
	noContacts := strings.Replace(validScopeYAML(""), "contacts: [security@example.test]", "contacts: []", 1)
	if _, err := Parse([]byte(noContacts)); err == nil {
		t.Error("empty contacts should fail")
	}
	noTargets := strings.Replace(strings.Replace(validScopeYAML(""), "allowed_domains: [example.test]", "allowed_domains: []", 1), `allowed_cidrs: ["203.0.113.0/24"]`, "allowed_cidrs: []", 1)
	if _, err := Parse([]byte(noTargets)); err == nil {
		t.Error("scope without allowed domains/CIDRs should fail")
	}
	if _, err := Parse([]byte("schema: wrong\n")); err == nil {
		t.Error("wrong schema should fail")
	}
}

func TestPrivateAndMetadataAddressRules(t *testing.T) {
	sc, err := Parse([]byte(validScopeYAML("")))
	if err != nil {
		t.Fatal(err)
	}
	// Loopback needs allow_private_addresses and CIDR.
	if err := sc.HostAllowed("127.0.0.1"); err == nil {
		t.Error("loopback should be blocked by default")
	}
	if err := sc.HostAllowed("169.254.169.254"); err == nil {
		t.Error("metadata IP must always be blocked")
	}
	priv := strings.Replace(validScopeYAML(""), "active_probing: false", "active_probing: false\nallow_private_addresses: true", 1)
	priv = strings.Replace(priv, `allowed_cidrs: ["203.0.113.0/24"]`, `allowed_cidrs: ["203.0.113.0/24", "127.0.0.0/8"]`, 1)
	sc2, err := Parse([]byte(priv))
	if err != nil {
		t.Fatal(err)
	}
	if err := sc2.URLAllowed("http://127.0.0.1:8080/mcp"); err != nil {
		t.Errorf("private allowed URL failed: %v", err)
	}
	if err := sc2.HostAllowed("169.254.169.254"); err == nil {
		t.Error("metadata IP must remain blocked even with allow_private_addresses")
	}
	if err := sc2.HostAllowed("10.0.0.1"); err == nil {
		t.Error("private IP outside allowed_cidrs must fail")
	}
}

func TestValidUntilDateInclusive(t *testing.T) {
	exp, err := ParseValidUntil("2026-12-31")
	if err != nil {
		t.Fatal(err)
	}
	if !exp.Equal(time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)) {
		t.Errorf("date expiry = %s", exp)
	}
	if exp2, err := ParseValidUntil("2026-12-31T10:00:00Z"); err != nil || !exp2.Equal(time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("RFC3339 expiry = %s, %v", exp2, err)
	}
	if _, err := ParseValidUntil("tomorrow"); err == nil {
		t.Error("invalid date should fail")
	}
}

func TestTransportValidation(t *testing.T) {
	sc := DefaultScope()
	sc.Engagement = "T"
	sc.Authorization = Authorization{Accepted: true, AuthorizedBy: "Lead", ValidUntil: "2099-01-01", Contacts: []string{"s@example.test"}}
	sc.AllowedDomains = []string{"example.test"}
	sc.Transport = ""
	if err := sc.Validate(time.Now()); err != nil || sc.Transport != TransportAuto {
		t.Errorf("default transport: %q err=%v", sc.Transport, err)
	}
	for _, ok := range []string{"auto", "streamable", "sse", "SSE"} {
		sc.Transport = ok
		if err := sc.Validate(time.Now()); err != nil {
			t.Errorf("transport %q should be valid: %v", ok, err)
		}
	}
	sc.Transport = "websocket"
	if err := sc.Validate(time.Now()); err == nil {
		t.Error("unknown transport should fail validation")
	}
}

func TestAlwaysBlockedAndLoopbackHelpers(t *testing.T) {
	if AlwaysBlockedIP(netParse("169.254.169.254")) != true || AlwaysBlockedIP(netParse("203.0.113.10")) {
		t.Error("AlwaysBlockedIP logic wrong")
	}
	if !IsLoopbackHost("localhost") || !IsLoopbackHost("127.0.0.1") || IsLoopbackHost("example.test") {
		t.Error("IsLoopbackHost logic wrong")
	}
}
