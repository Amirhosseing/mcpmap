// Command mcpmap performs authorized, passive-first discovery and safe,
// read-only, rate-limited fingerprinting of MCP, A2A and agent endpoints.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Amirhosseing/mcpmap/internal/discover"
	"github.com/Amirhosseing/mcpmap/internal/inventory"
	"github.com/Amirhosseing/mcpmap/internal/probe"
	"github.com/Amirhosseing/mcpmap/internal/report"
	"github.com/Amirhosseing/mcpmap/internal/risk"
	"github.com/Amirhosseing/mcpmap/internal/scope"
	"github.com/Amirhosseing/mcpmap/internal/selftest"
	"github.com/Amirhosseing/mcpmap/internal/version"
)

const (
	exitOK       = 0
	exitError    = 1
	exitFindings = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stdout)
		return exitOK
	}
	cmd := strings.ToLower(args[0])
	rest := args[1:]
	switch cmd {
	case "help", "--help", "-h":
		usage(stdout)
		return exitOK
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "mcpmap "+version.String())
		return exitOK
	case "scan":
		return cmdScan(rest, stdout, stderr)
	case "plan":
		return cmdScan(append([]string{"--plan-only"}, rest...), stdout, stderr)
	case "diff":
		return cmdDiff(rest, stdout, stderr)
	case "keygen":
		return cmdKeygen(rest, stdout, stderr)
	case "sign":
		return cmdSign(rest, stdout, stderr)
	case "verify":
		return cmdVerify(rest, stdout, stderr)
	case "init-scope":
		return cmdInitScope(rest, stdout, stderr)
	case "detections":
		return cmdDetections(rest, stdout, stderr)
	case "doctor":
		return cmdDoctor(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "mcpmap: unknown command %q\n\n", args[0])
		usage(stderr)
		return exitError
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `mcpmap — passive-first external attack surface discovery for MCP, A2A and agent endpoints

Safety model:
  * Requires a written scope file with authorization.accepted=true, contacts and expiry.
  * Passive-first: CT logs, DNS and candidate planning make NO requests to targets.
  * Active probes require BOTH active_probing: true in the scope AND --active on the CLI.
  * Every request is rate-limited, per-host/total budgeted, audited, and read-only.
  * Only MCP initialize/tools/list, agent-card/OAuth metadata GETs and TLS/HTML
    fingerprint GETs are implemented. There is NO tools/call, exploitation or auth bypass.

Usage:
  mcpmap <command> [flags] [arguments]

Commands:
  init-scope   Write a template scope.yaml to fill in and get authorized
  plan         Discover hosts and candidates without sending any probe traffic
  scan         Discover, optionally probe with --active, analyze and report
  diff         Compare two saved inventory files
  keygen       Generate an Ed25519 key pair for signing inventories/audit logs
  sign         Sign a file (inventory JSON or audit JSONL) into a detached <file>.sig
  verify       Verify a detached signature against a file and a pinned public key
  detections   List built-in ASM risk rules
  doctor       Run an offline end-to-end self-test using local dummy servers
  version      Print version information

Examples:
  mcpmap init-scope --output scope.yaml
  mcpmap plan --scope scope.yaml --passive-fixture passive.json --out html --output plan.html
  mcpmap scan --scope scope.yaml --passive-fixture passive.json --active \
              --audit audit.jsonl --out json --output report.json --fail-on high
  mcpmap scan --scope scope.yaml --active --save-inventory inventory.json \
              --baseline previous-inventory.json --out html --output report.html
  mcpmap diff previous-inventory.json inventory.json

Exit codes:
  0  success
  1  usage/runtime error, invalid/expired scope, or integrity/setup failure
  2  scan findings met the --fail-on threshold (default high)
`)
}

// ---------- helpers ----------

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func parseCommand(fs *flag.FlagSet, args []string) ([]string, int, error) {
	var flagArgs, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArgs = append(flagArgs, a)
			if strings.Contains(a, "=") {
				continue
			}
			name := strings.TrimLeft(a, "-")
			f := fs.Lookup(name)
			if f == nil {
				continue
			}
			if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
				continue
			}
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		positional = append(positional, a)
	}
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, exitOK, err
		}
		return nil, exitError, err
	}
	return positional, -1, nil
}

func fail(stderr io.Writer, err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	fmt.Fprintf(stderr, "mcpmap: %v\n", err)
	return exitError
}

func writeOutput(path, content string, stdout io.Writer) error {
	if path == "" || path == "-" {
		_, err := io.WriteString(stdout, content)
		return err
	}
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

func validFailOn(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "none", "critical", "high", "medium", "low":
		return true
	default:
		return false
	}
}

func renderReport(rep report.ScanReport, format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "text":
		return report.RenderText(rep), nil
	case "json":
		return report.RenderJSON(rep)
	case "markdown", "md":
		return report.RenderMarkdown(rep), nil
	case "html":
		return report.RenderHTML(rep)
	default:
		return "", fmt.Errorf("invalid --out %q (want text, json, markdown or html)", format)
	}
}

// ---------- scan ----------

func cmdScan(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("scan", stderr)
	scopePath := fs.String("scope", "", "authorization scope YAML/JSON file (required)")
	active := fs.Bool("active", false, "perform safe active probes (also requires active_probing: true in scope)")
	planOnly := fs.Bool("plan-only", false, "discover and build candidate inventory only; never probe")
	fixture := fs.String("passive-fixture", "", "offline passive-discovery fixture JSON (skips CT/DNS network calls)")
	auditPath := fs.String("audit", "", "JSONL audit log path (default <output>.audit.jsonl or mcpmap-audit.jsonl)")
	output := fs.String("output", "", "write report to file instead of stdout")
	fs.StringVar(output, "o", "", "write report to file (alias for --output)")
	outFmt := fs.String("out", "text", "output format: text, json, markdown, html")
	failOn := fs.String("fail-on", "high", "exit 2 if findings meet this severity: critical, high, medium, low, none")
	baselinePath := fs.String("baseline", "", "baseline inventory JSON for diff findings")
	saveInv := fs.String("save-inventory", "", "write current inventory JSON (if it exists and --baseline is unset, it is used as baseline)")
	nowFlag := fs.String("now", "", "fixed RFC3339 timestamp for generated_at/observed_at (testing/reproducibility)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mcpmap scan --scope scope.yaml [flags]")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) > 0 {
		return fail(stderr, fmt.Errorf("scan takes no positional arguments (got %q); use --scope", positional[0]))
	}
	if strings.TrimSpace(*scopePath) == "" {
		fs.Usage()
		return fail(stderr, fmt.Errorf("--scope is required"))
	}
	if !validFailOn(*failOn) {
		return fail(stderr, fmt.Errorf("invalid --fail-on %q", *failOn))
	}
	sc, err := scope.Load(*scopePath)
	if err != nil {
		return fail(stderr, err)
	}
	now := time.Now().UTC()
	if strings.TrimSpace(*nowFlag) != "" {
		t, err := time.Parse(time.RFC3339, *nowFlag)
		if err != nil {
			return fail(stderr, fmt.Errorf("invalid --now %q: %w", *nowFlag, err))
		}
		now = t.UTC()
	}
	activeRequested := sc.ActiveProbing && *active && !*planOnly
	var warnings []string
	if *active && !sc.ActiveProbing {
		warnings = append(warnings, "--active ignored: scope active_probing is false (passive/plan only)")
	}
	if *planOnly && *active {
		warnings = append(warnings, "--plan-only set: --active ignored, no probes will be sent")
	}
	mode := "passive"
	if *planOnly {
		mode = "plan"
	} else if activeRequested {
		mode = "active"
	}

	ctx := context.Background()
	passive, err := discover.Build(ctx, sc, *fixture, now, nil)
	if err != nil {
		return fail(stderr, fmt.Errorf("passive discovery: %w", err))
	}
	warnings = append(warnings, passive.Warnings...)

	inv := inventory.Inventory{Schema: inventory.Schema, GeneratedAt: now.Format(time.RFC3339), Engagement: sc.Engagement}

	var audit *probe.Audit
	var auditOut string
	var prober *probe.Prober
	if activeRequested {
		auditOut = strings.TrimSpace(*auditPath)
		if auditOut == "" {
			if *output != "" && *output != "-" {
				auditOut = strings.TrimSuffix(*output, filepath.Ext(*output)) + ".audit.jsonl"
			} else {
				auditOut = "mcpmap-audit.jsonl"
			}
		}
		audit, err = probe.OpenAudit(auditOut, func() time.Time { return now })
		if err != nil {
			return fail(stderr, fmt.Errorf("open audit log: %w", err))
		}
		defer audit.Close()
		audit.Log(probe.AuditEntry{Action: "scan_start", Note: fmt.Sprintf("engagement=%s targets=%d source=%s", sc.Engagement, len(passive.Candidates), filepath.Base(*scopePath))})
		prober = probe.NewProber(sc, audit, func() time.Time { return now })
		for _, c := range passive.Candidates {
			inv.Assets = append(inv.Assets, prober.Probe(ctx, c))
		}
		audit.Log(probe.AuditEntry{Action: "scan_complete", Note: fmt.Sprintf("assets=%d requests=%d skipped=%d", len(inv.Assets), audit.Requests(), audit.Skipped())})
	} else {
		for _, c := range passive.Candidates {
			kind := c.Kind
			if kind == "" || kind == "auto" {
				kind = inventory.KindUnknown
			}
			inv.Assets = append(inv.Assets, inventory.Asset{
				ID: inventory.AssetID(c.URL), URL: c.URL, Host: c.Host, IPs: append([]string(nil), c.IPs...),
				Scheme: c.Scheme, Port: c.Port, Path: c.Path, Kind: kind, State: inventory.StateCandidate,
				Source: c.Source, ObservedAt: now.Format(time.RFC3339),
			})
		}
	}
	inv.Normalize()

	var baseline *inventory.Inventory
	basePath := strings.TrimSpace(*baselinePath)
	if basePath == "" && strings.TrimSpace(*saveInv) != "" {
		if _, err := os.Stat(*saveInv); err == nil {
			basePath = *saveInv
		}
	}
	if basePath != "" {
		b, err := inventory.Load(basePath)
		if err != nil {
			return fail(stderr, fmt.Errorf("load baseline inventory: %w", err))
		}
		baseline = &b
	}
	var diff *inventory.Diff
	if baseline != nil {
		d := inventory.DiffInventories(*baseline, inv)
		diff = &d
	}
	if strings.TrimSpace(*saveInv) != "" {
		if err := inventory.Save(inv, *saveInv); err != nil {
			return fail(stderr, fmt.Errorf("save inventory: %w", err))
		}
	}
	findings := risk.Analyze(inv, baseline)
	requests, skipped := 0, 0
	if audit != nil {
		requests, skipped = audit.Requests(), audit.Skipped()
	}
	rep := report.Build(report.BuildOptions{
		Version: version.Version, GeneratedAt: now.Format(time.RFC3339), Engagement: sc.Engagement, Mode: mode,
		Scope: sc, ActiveProbPerformed: activeRequested, Hosts: passive.Hosts, Inventory: inv, Findings: findings,
		Diff: diff, AuditLog: auditOut, Requests: requests, Skipped: skipped, Warnings: warnings,
	})
	content, err := renderReport(rep, *outFmt)
	if err != nil {
		return fail(stderr, err)
	}
	if err := writeOutput(*output, content, stdout); err != nil {
		return fail(stderr, err)
	}
	if *output != "" && *output != "-" {
		fmt.Fprintf(stderr, "mcpmap: mode=%s assets=%d findings=%d requests=%d; report written to %s\n", mode, len(inv.Assets), len(findings), requests, *output)
	}
	for _, f := range findings {
		if risk.MeetsThreshold(f.Severity, *failOn) {
			return exitFindings
		}
	}
	return exitOK
}

// ---------- diff ----------

func cmdDiff(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("diff", stderr)
	outFmt := fs.String("out", "text", "output format: text, json, markdown")
	output := fs.String("output", "", "write diff to file")
	fs.StringVar(output, "o", "", "write diff to file (alias)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mcpmap diff [flags] <baseline-inventory.json> <current-inventory.json>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) != 2 {
		fs.Usage()
		return exitError
	}
	oldInv, err := inventory.Load(positional[0])
	if err != nil {
		return fail(stderr, fmt.Errorf("baseline: %w", err))
	}
	newInv, err := inventory.Load(positional[1])
	if err != nil {
		return fail(stderr, fmt.Errorf("current: %w", err))
	}
	d := inventory.DiffInventories(oldInv, newInv)
	var content string
	switch strings.ToLower(*outFmt) {
	case "text":
		content = renderDiffText(d)
	case "json":
		b, _ := json.MarshalIndent(d, "", "  ")
		content = string(b) + "\n"
	case "markdown", "md":
		content = renderDiffMarkdown(d)
	default:
		return fail(stderr, fmt.Errorf("invalid --out %q", *outFmt))
	}
	if err := writeOutput(*output, content, stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

func renderDiffText(d inventory.Diff) string {
	var b strings.Builder
	a, r, c := d.Summary()
	fmt.Fprintf(&b, "Inventory diff: added=%d removed=%d changed=%d\n", a, r, c)
	for _, x := range d.Added {
		fmt.Fprintf(&b, "+ %s  kind=%s state=%s\n", x.URL, x.Kind, x.State)
	}
	for _, x := range d.Removed {
		fmt.Fprintf(&b, "- %s  kind=%s state=%s\n", x.URL, x.Kind, x.State)
	}
	for _, ch := range d.Changed {
		fmt.Fprintf(&b, "~ %s  kind=%s  %s\n", ch.URL, ch.Kind, strings.Join(ch.Changes, "; "))
	}
	return b.String()
}

func renderDiffMarkdown(d inventory.Diff) string {
	var b strings.Builder
	a, r, c := d.Summary()
	fmt.Fprintf(&b, "# Inventory diff\n\n**Added:** %d · **Removed:** %d · **Changed:** %d\n\n", a, r, c)
	if len(d.Added) > 0 {
		b.WriteString("## Added\n\n")
		for _, x := range d.Added {
			fmt.Fprintf(&b, "- `%s` (%s, %s)\n", x.URL, x.Kind, x.State)
		}
		b.WriteString("\n")
	}
	if len(d.Removed) > 0 {
		b.WriteString("## Removed\n\n")
		for _, x := range d.Removed {
			fmt.Fprintf(&b, "- `%s` (%s, %s)\n", x.URL, x.Kind, x.State)
		}
		b.WriteString("\n")
	}
	if len(d.Changed) > 0 {
		b.WriteString("## Changed\n\n")
		for _, ch := range d.Changed {
			fmt.Fprintf(&b, "- `%s`: %s\n", ch.URL, strings.Join(ch.Changes, "; "))
		}
	}
	return b.String()
}

// ---------- init-scope ----------

func cmdKeygen(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("keygen", stderr)
	priv := fs.String("private", "mcpmap-private.pem", "private key output path (PKCS#8 PEM)")
	pub := fs.String("public", "mcpmap-public.pem", "public key output path (PKIX PEM)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mcpmap keygen [flags]")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) > 0 {
		return fail(stderr, fmt.Errorf("keygen takes no positional arguments (got %q)", positional[0]))
	}
	keyID, err := inventory.GenerateKeypair(*priv, *pub)
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "Key ID: %s\nPrivate key: %s\nPublic key: %s\n", keyID, *priv, *pub)
	return exitOK
}

func cmdSign(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("sign", stderr)
	key := fs.String("key", "", "Ed25519 private key PEM path (required)")
	output := fs.String("output", "", "detached signature output path (default <file>.sig)")
	fs.StringVar(output, "o", "", "detached signature output path (alias for --output)")
	nowFlag := fs.String("now", "", "fixed RFC3339 signing time (default now)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mcpmap sign [flags] <inventory.json|audit.jsonl>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) != 1 {
		fs.Usage()
		return exitError
	}
	if strings.TrimSpace(*key) == "" {
		return fail(stderr, fmt.Errorf("--key is required"))
	}
	now := time.Now().UTC()
	if strings.TrimSpace(*nowFlag) != "" {
		t, err := time.Parse(time.RFC3339, *nowFlag)
		if err != nil {
			return fail(stderr, fmt.Errorf("invalid --now %q (want RFC3339): %w", *nowFlag, err))
		}
		now = t.UTC()
	}
	out := *output
	if out == "" {
		out = inventory.SignaturePath(positional[0])
	}
	sig, err := inventory.SignFile(positional[0], *key, out, now)
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "Signed %s with key %s; signature written to %s (sha256 %s)\n", positional[0], sig.KeyID, out, sig.SHA256)
	return exitOK
}

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("verify", stderr)
	pubKey := fs.String("public-key", "", "Ed25519 public key PEM path (required)")
	sigPath := fs.String("sig", "", "detached signature path (default <file>.sig)")
	asJSON := fs.Bool("json", false, "emit signature metadata as JSON")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mcpmap verify [flags] <inventory.json|audit.jsonl>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) != 1 {
		fs.Usage()
		return exitError
	}
	if strings.TrimSpace(*pubKey) == "" {
		return fail(stderr, fmt.Errorf("--public-key is required"))
	}
	sig, err := inventory.VerifyFile(positional[0], *pubKey, *sigPath)
	if err != nil {
		return fail(stderr, err)
	}
	if *asJSON {
		b, _ := json.MarshalIndent(sig, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return exitOK
	}
	fmt.Fprintf(stdout, "OK: signature verified for %s (key_id %s, algorithm %s, signed_at %s, sha256 %s)\n", positional[0], sig.KeyID, sig.Algorithm, sig.SignedAt, sig.SHA256)
	return exitOK
}

func cmdInitScope(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("init-scope", stderr)
	output := fs.String("output", "", "write scope template to file")
	fs.StringVar(output, "o", "", "write scope template to file (alias)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mcpmap init-scope [flags]")
		fs.PrintDefaults()
	}
	if _, code, err := parseCommand(fs, args); err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	sc := scope.DefaultScope()
	sc.Engagement = "CHANGE-ME-ENGAGEMENT"
	sc.Authorization.AuthorizedBy = "CHANGE-ME (name/role of authorizing person)"
	sc.Authorization.Contacts = []string{"security@example.com"}
	sc.AllowedDomains = []string{"example.com"}
	sc.Seeds = []string{"example.com"}
	sc.Limits = scope.Limits{RequestsPerSecond: 2, MaxRequestsPerHost: 6, MaxTotalRequests: 100, TimeoutSeconds: 5, MaxResponseBytes: 65536}
	sc.Passive = scope.Passive{CT: true, DNS: true, CTSource: "certspotter"}
	b, err := yaml.Marshal(sc)
	if err != nil {
		return fail(stderr, err)
	}
	header := "# MCPMap authorization scope template.\n# 1. Get written authorization from the asset owner.\n# 2. Set authorization.accepted: true, authorized_by, contacts and valid_until.\n# 3. List only domains/CIDRs you are authorized to assess. active_probing stays false until you approve probes.\n# 4. Run `mcpmap plan` first, review candidates, then run `mcpmap scan --active`.\n"
	if err := writeOutput(*output, header+string(b), stdout); err != nil {
		return fail(stderr, err)
	}
	if *output != "" {
		fmt.Fprintf(stderr, "mcpmap: wrote scope template to %s; fill in authorization before running plan/scan\n", *output)
	}
	return exitOK
}

// ---------- detections ----------

func cmdDetections(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("detections", stderr)
	asJSON := fs.Bool("json", false, "emit JSON")
	output := fs.String("output", "", "write output to file")
	fs.StringVar(output, "o", "", "write output to file (alias)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mcpmap detections [flags]")
		fs.PrintDefaults()
	}
	if _, code, err := parseCommand(fs, args); err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	rules := risk.Rules()
	if *asJSON {
		b, _ := json.MarshalIndent(rules, "", "  ")
		if err := writeOutput(*output, string(b)+"\n", stdout); err != nil {
			return fail(stderr, err)
		}
		return exitOK
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%-8s %-9s %s\n", "ID", "SEVERITY", "TITLE")
	for _, r := range rules {
		fmt.Fprintf(&b, "%-8s %-9s %s\n", r.ID, r.Severity, r.Title)
	}
	fmt.Fprintf(&b, "\n%d built-in ASM risk rules\n", len(rules))
	if err := writeOutput(*output, b.String(), stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

// ---------- doctor ----------

func cmdDoctor(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("doctor", stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mcpmap doctor")
	}
	if _, code, err := parseCommand(fs, args); err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	res, err := selftest.Run()
	if err != nil {
		fmt.Fprintf(stdout, "FAIL: %v\n", err)
		return exitError
	}
	fmt.Fprintln(stdout, "MCPMap self-test (local dummy servers + synthetic baseline; no public network)")
	fmt.Fprintf(stdout, "scope authorization gate: enforced\n")
	fmt.Fprintf(stdout, "requests to local dummy servers: %d\n", res.Requests)
	fmt.Fprintf(stdout, "assets probed/observed: %d\n", res.Assets)
	fmt.Fprintf(stdout, "findings: %d\n", len(res.Findings))
	counts := map[string]int{}
	for _, f := range res.Findings {
		counts[f.RuleID]++
	}
	rules := risk.Rules()
	covered := 0
	for _, r := range rules {
		if counts[r.ID] > 0 {
			covered++
		}
		fmt.Fprintf(stdout, "  %-8s %-8s findings=%-2d %s\n", r.ID, r.Severity, counts[r.ID], r.Title)
	}
	sort.Strings(res.Warnings)
	for _, w := range res.Warnings {
		fmt.Fprintf(stdout, "warning: %s\n", w)
	}
	fmt.Fprintf(stdout, "rule coverage on self-test: %d/%d\n", covered, len(rules))
	if covered != len(rules) {
		fmt.Fprintln(stdout, "status: FAIL")
		return exitError
	}
	fmt.Fprintln(stdout, "status: OK")
	return exitOK
}
