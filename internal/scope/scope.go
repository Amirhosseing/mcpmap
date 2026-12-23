// Package scope loads and enforces the authorization boundary for MCPMap.
// No request may leave the allowed domains/CIDRs, and scans require explicit
// written authorization metadata.
package scope

import (
	"bytes"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const Schema = "mcpmap.scope/v1"

// MCP transport modes.
const (
	TransportAuto       = "auto"
	TransportStreamable = "streamable"
	TransportSSE        = "sse"
)

// Scope is the engagement authorization file.
type Scope struct {
	Schema                string        `yaml:"schema" json:"schema"`
	Engagement            string        `yaml:"engagement" json:"engagement"`
	Authorization         Authorization `yaml:"authorization" json:"authorization"`
	AllowedDomains        []string      `yaml:"allowed_domains" json:"allowed_domains"`
	AllowedCIDRs          []string      `yaml:"allowed_cidrs" json:"allowed_cidrs"`
	AllowPrivateAddresses bool          `yaml:"allow_private_addresses" json:"allow_private_addresses"`
	Endpoints             []Endpoint    `yaml:"endpoints" json:"endpoints"`
	Seeds                 []string      `yaml:"seeds" json:"seeds"`
	ActiveProbing         bool          `yaml:"active_probing" json:"active_probing"`
	Transport             string        `yaml:"transport,omitempty" json:"transport,omitempty"`
	Limits                Limits        `yaml:"limits" json:"limits"`
	Passive               Passive       `yaml:"passive" json:"passive"`

	domains []string
	nets    []*net.IPNet
}

type Authorization struct {
	Accepted     bool     `yaml:"accepted" json:"accepted"`
	AuthorizedBy string   `yaml:"authorized_by" json:"authorized_by"`
	ValidUntil   string   `yaml:"valid_until" json:"valid_until"`
	Contacts     []string `yaml:"contacts" json:"contacts"`
	Notes        string   `yaml:"notes,omitempty" json:"notes,omitempty"`
}

type Endpoint struct {
	URL  string `yaml:"url" json:"url"`
	Kind string `yaml:"kind,omitempty" json:"kind,omitempty"`
}

type Limits struct {
	RequestsPerSecond  float64 `yaml:"requests_per_second" json:"requests_per_second"`
	MaxRequestsPerHost int     `yaml:"max_requests_per_host" json:"max_requests_per_host"`
	MaxTotalRequests   int     `yaml:"max_total_requests" json:"max_total_requests"`
	TimeoutSeconds     int     `yaml:"timeout_seconds" json:"timeout_seconds"`
	MaxResponseBytes   int64   `yaml:"max_response_bytes" json:"max_response_bytes"`
}

type Passive struct {
	CT       bool   `yaml:"ct" json:"ct"`
	DNS      bool   `yaml:"dns" json:"dns"`
	CTSource string `yaml:"ct_source,omitempty" json:"ct_source,omitempty"`
}

var domainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// DefaultScope returns a safe template scope requiring the operator to fill in
// authorization and targets.
func DefaultScope() Scope {
	return Scope{
		Schema: "mcpmap.scope/v1",
		Authorization: Authorization{
			Accepted:   false,
			ValidUntil: time.Now().UTC().AddDate(0, 1, 0).Format("2006-01-02"),
		},
		ActiveProbing: false,
		Limits: Limits{
			RequestsPerSecond: 2, MaxRequestsPerHost: 6, MaxTotalRequests: 100, TimeoutSeconds: 5, MaxResponseBytes: 65536,
		},
		Passive: Passive{CT: true, DNS: true, CTSource: "certspotter"},
	}
}

// Load parses a YAML or JSON scope file with defaults applied.
func Load(path string) (*Scope, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse parses scope YAML/JSON with strict fields.
func Parse(data []byte) (*Scope, error) {
	s := DefaultScope()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("parse scope: %w", err)
	}
	if err := s.Validate(time.Now().UTC()); err != nil {
		return nil, err
	}
	return &s, nil
}

// Validate enforces authorization and normalizes the scope.
func (s *Scope) Validate(now time.Time) error {
	if s.Schema != Schema {
		return fmt.Errorf("scope schema must be %q, got %q", Schema, s.Schema)
	}
	if strings.TrimSpace(s.Engagement) == "" {
		return fmt.Errorf("engagement is required")
	}
	if !s.Authorization.Accepted {
		return fmt.Errorf("authorization.accepted must be true; refusing to scan without explicit authorization")
	}
	if strings.TrimSpace(s.Authorization.AuthorizedBy) == "" {
		return fmt.Errorf("authorization.authorized_by is required")
	}
	if len(s.Authorization.Contacts) == 0 {
		return fmt.Errorf("authorization.contacts requires at least one contact")
	}
	expiry, err := ParseValidUntil(s.Authorization.ValidUntil)
	if err != nil {
		return fmt.Errorf("authorization.valid_until: %w", err)
	}
	if now.After(expiry) {
		return fmt.Errorf("authorization expired on %s", expiry.Format(time.RFC3339))
	}
	if s.Limits.RequestsPerSecond <= 0 || s.Limits.MaxRequestsPerHost <= 0 || s.Limits.MaxTotalRequests <= 0 || s.Limits.TimeoutSeconds <= 0 || s.Limits.MaxResponseBytes <= 0 {
		return fmt.Errorf("limits must all be positive (requests_per_second, max_requests_per_host, max_total_requests, timeout_seconds, max_response_bytes)")
	}
	t := strings.ToLower(strings.TrimSpace(s.Transport))
	if t == "" {
		t = TransportAuto
	}
	if t != TransportAuto && t != TransportStreamable && t != TransportSSE {
		return fmt.Errorf("transport must be auto, streamable or sse")
	}
	s.Transport = t
	if s.Passive.CTSource == "" {
		s.Passive.CTSource = "certspotter"
	}
	if s.Passive.CTSource != "certspotter" && s.Passive.CTSource != "crt.sh" && s.Passive.CTSource != "fixture" {
		return fmt.Errorf("passive.ct_source must be certspotter, crt.sh or fixture")
	}
	s.domains = s.domains[:0]
	for _, raw := range s.AllowedDomains {
		d := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
		if d == "" || strings.Contains(d, "*") || strings.Contains(d, "/") || strings.Contains(d, ":") {
			return fmt.Errorf("invalid allowed_domain %q", raw)
		}
		if net.ParseIP(d) != nil {
			return fmt.Errorf("allowed_domains entry %q is an IP address; use allowed_cidrs", raw)
		}
		if !domainRe.MatchString(d) {
			return fmt.Errorf("invalid allowed_domain %q", raw)
		}
		s.domains = append(s.domains, d)
	}
	s.nets = s.nets[:0]
	for _, raw := range s.AllowedCIDRs {
		_, ipnet, err := net.ParseCIDR(strings.TrimSpace(raw))
		if err != nil {
			return fmt.Errorf("invalid allowed_cidr %q: %w", raw, err)
		}
		s.nets = append(s.nets, ipnet)
	}
	if len(s.domains) == 0 && len(s.nets) == 0 {
		return fmt.Errorf("at least one allowed_domains or allowed_cidrs entry is required")
	}
	for _, ep := range s.Endpoints {
		if err := s.URLAllowed(ep.URL); err != nil {
			return fmt.Errorf("endpoint %q: %w", ep.URL, err)
		}
	}
	for _, seed := range s.Seeds {
		seed = strings.ToLower(strings.Trim(strings.TrimSpace(seed), "."))
		if seed == "" || net.ParseIP(seed) != nil || !domainRe.MatchString(seed) {
			return fmt.Errorf("invalid seed %q", seed)
		}
		if !s.DomainInScope(seed) {
			return fmt.Errorf("seed %q is not within allowed_domains", seed)
		}
	}
	return nil
}

// ParseValidUntil accepts YYYY-MM-DD (valid through end of that UTC day) or RFC3339.
func ParseValidUntil(v string) (time.Time, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}, fmt.Errorf("valid_until is required")
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse("2006-01-02", v)
	if err != nil {
		return time.Time{}, fmt.Errorf("must be YYYY-MM-DD or RFC3339, got %q", v)
	}
	return t.Add(24*time.Hour - time.Second).UTC(), nil
}

// DomainInScope reports whether host is an allowed domain or a subdomain of one.
func (s *Scope) DomainInScope(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	for _, d := range s.domains {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

func (s *Scope) ipInCIDRs(ip net.IP) bool {
	for _, n := range s.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// AlwaysBlockedIP reports link-local / metadata / multicast ranges that are
// never valid external ASM targets.
func AlwaysBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4[0] == 169 && ip4[1] == 254 || ip4.IsLinkLocalUnicast() || ip4.IsMulticast() || ip4.Equal(net.IPv4bcast)
	}
	return ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

func IsPrivateIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}

// HostAllowed checks an IP literal or hostname against allowed domains/CIDRs.
// Private and loopback IPs require allow_private_addresses: true and must be in allowed_cidrs.
func (s *Scope) HostAllowed(host string) error {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return fmt.Errorf("empty host")
	}
	if ip := net.ParseIP(h); ip != nil {
		return s.IPAllowed(ip)
	}
	if !s.DomainInScope(h) {
		return fmt.Errorf("host %q is outside allowed_domains", host)
	}
	return nil
}

// IPAllowed checks a resolved IP address against the scope's address policy.
// It is applied to every address a hostname resolves to (and at dial time) so
// a name in allowed_domains cannot be used to reach link-local, metadata,
// loopback or private addresses.
func (s *Scope) IPAllowed(ip net.IP) error {
	if ip == nil {
		return fmt.Errorf("empty IP address")
	}
	if AlwaysBlockedIP(ip) {
		return fmt.Errorf("IP %s is link-local/metadata/multicast and always blocked", ip)
	}
	if IsPrivateIP(ip) && !s.AllowPrivateAddresses {
		return fmt.Errorf("IP %s is private/loopback; set allow_private_addresses: true and add it to allowed_cidrs", ip)
	}
	if !s.ipInCIDRs(ip) {
		return fmt.Errorf("IP %s is not in allowed_cidrs", ip)
	}
	return nil
}

// URLAllowed validates an absolute http(s) URL against the scope.
func (s *Scope) URLAllowed(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("only http and https are allowed")
	}
	if u.User != nil {
		return fmt.Errorf("URLs with userinfo are not allowed")
	}
	if u.Hostname() == "" {
		return fmt.Errorf("URL has no host")
	}
	if port := u.Port(); port != "" {
		if p, err := net.LookupPort("tcp", port); err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("invalid port %q", port)
		}
	}
	return s.HostAllowed(u.Hostname())
}

// IsLoopbackHost reports whether host is loopback (used to avoid noisy findings in local tests).
func IsLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	return h == "localhost" || strings.HasSuffix(h, ".localhost") || (net.ParseIP(h) != nil && net.ParseIP(h).IsLoopback())
}
