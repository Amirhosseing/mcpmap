package probe

import (
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Amirhosseing/mcpmap/internal/scope"
)

func guardTestScope(t *testing.T, allowedDomains, allowedCIDRs []string, allowPrivate bool) *scope.Scope {
	t.Helper()
	sc := scope.DefaultScope()
	sc.Engagement = "TEST"
	sc.Authorization = scope.Authorization{Accepted: true, AuthorizedBy: "Test Lead", ValidUntil: "2099-01-01", Contacts: []string{"test@localhost"}}
	sc.AllowedDomains = allowedDomains
	sc.AllowedCIDRs = allowedCIDRs
	sc.AllowPrivateAddresses = allowPrivate
	sc.Limits = scope.Limits{RequestsPerSecond: 5, MaxRequestsPerHost: 10, MaxTotalRequests: 20, TimeoutSeconds: 5, MaxResponseBytes: 65536}
	if err := sc.Validate(time.Now()); err != nil {
		t.Fatalf("scope validate: %v", err)
	}
	return &sc
}

// Regression: a hostname allowed by name must not be able to reach a
// loopback/private/link-local address by resolving to one. HostAllowed only
// checks the name, so the prober's transport must reject the resolved address
// at dial time when allow_private_addresses is false.
func TestProberBlocksHostnameResolvingToLoopback(t *testing.T) {
	sc := guardTestScope(t, []string{"example.test"}, []string{"203.0.113.0/24"}, false)

	// The prober's transport must install the dial-time address guard.
	p := NewProber(sc, nil, nil)
	tr, ok := p.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("prober client transport is %T, want *http.Transport", p.client.Transport)
	}
	if tr.DialContext == nil {
		t.Fatalf("prober transport has no DialContext guard installed")
	}

	// The guard must reject a hostname that resolves to loopback, even though
	// the name itself is permitted by allowed_domains.
	if err := sc.HostAllowed("localhost"); err == nil {
		// localhost is not in allowed_domains here; the point is the dial guard.
	}
	dial := guardedDial(sc, &net.Dialer{Timeout: time.Second})
	conn, err := dial(t.Context(), "tcp", "localhost:9")
	if err == nil {
		conn.Close()
		t.Fatalf("dial to localhost succeeded, want blocked address error")
	}
	if !strings.Contains(err.Error(), "blocked address") {
		t.Fatalf("expected a blocked-address error, got: %v", err)
	}
}

// A name in allowed_domains that resolves to a blocked address must be refused
// by the guard even though HostAllowed accepts the name.
func TestAllowedNameStillBlockedAtDialTime(t *testing.T) {
	sc := guardTestScope(t, []string{"localhost.test"}, []string{"203.0.113.0/24"}, false)
	// Simulate the name resolving to loopback: the guard's address check must
	// reject the loopback address under this scope.
	if err := sc.IPAllowed(net.ParseIP("127.0.0.1")); err == nil {
		t.Fatalf("127.0.0.1 must be rejected when allow_private_addresses is false")
	}
	if err := sc.IPAllowed(net.ParseIP("169.254.169.254")); err == nil {
		t.Fatalf("metadata address must always be rejected")
	}
}

// An IP literal that is always-blocked (metadata) must be rejected by IPAllowed,
// even when private addresses are allowed.
func TestIPAllowedRejectsAlwaysBlocked(t *testing.T) {
	sc := guardTestScope(t, nil, []string{"0.0.0.0/0"}, true)
	if err := sc.IPAllowed(net.ParseIP("169.254.169.254")); err == nil {
		t.Fatalf("metadata IP should always be blocked")
	}
}

// With private addresses explicitly allowed and the range in allowed_cidrs,
// the guard must permit the address.
func TestDialGuardAllowsPrivateWhenConfigured(t *testing.T) {
	sc := guardTestScope(t, nil, []string{"127.0.0.0/8"}, true)
	if err := sc.IPAllowed(net.ParseIP("127.0.0.1")); err != nil {
		t.Fatalf("127.0.0.1 should be allowed when configured: %v", err)
	}
}

// A private address that is not covered by allowed_cidrs must be rejected even
// when allow_private_addresses is true.
func TestIPAllowedRequiresCIDRForPrivate(t *testing.T) {
	sc := guardTestScope(t, []string{"example.test"}, []string{"203.0.113.0/24"}, true)
	if err := sc.IPAllowed(net.ParseIP("10.0.0.5")); err == nil {
		t.Fatalf("10.0.0.5 is private and outside allowed_cidrs, want rejection")
	}
}
