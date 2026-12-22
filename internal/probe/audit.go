// Package probe implements the safe, rate-limited, read-only HTTP/MCP/A2A
// probing engine and its hash-chained audit log.
package probe

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// AuditGenesisHash is the fixed prev_hash of the first entry in an audit log.
const AuditGenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// AuditEntry is one line in the JSONL audit log.
//
// PrevHash is the hash of the previous entry (AuditGenesisHash for the first
// entry) and Hash is the SHA-256 over the canonical JSON encoding of this
// entry without the hash field (including prev_hash). See docs/audit-log.md.
type AuditEntry struct {
	Seq        int    `json:"seq"`
	Time       string `json:"time"`
	Action     string `json:"action"`
	Method     string `json:"method,omitempty"`
	URL        string `json:"url,omitempty"`
	Host       string `json:"host,omitempty"`
	Status     int    `json:"status,omitempty"`
	Bytes      int64  `json:"bytes,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	Note       string `json:"note,omitempty"`
	PrevHash   string `json:"prev_hash"`
	Hash       string `json:"hash,omitempty"`
}

// Audit is a mutex-protected JSONL audit logger.
type Audit struct {
	mu       sync.Mutex
	w        io.Writer
	file     *os.File
	seq      int
	prevHash string
	requests int
	skipped  int
	Now      func() time.Time
}

// OpenAudit opens an audit log file (or stdout when path is "-"). If the file
// already contains a valid hash-chained log, the chain is continued from its
// last entry; an existing tampered, truncated or legacy (unchained) log is
// rejected instead of being extended.
func OpenAudit(path string, now func() time.Time) (*Audit, error) {
	if now == nil {
		now = time.Now
	}
	a := &Audit{Now: now, prevHash: AuditGenesisHash}
	if path == "" || path == "-" {
		a.w = os.Stdout
		return a, nil
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	if existing, err := os.ReadFile(path); err == nil && len(bytes.TrimSpace(existing)) > 0 {
		res := VerifyAudit(existing, "", -1)
		if !res.OK {
			return nil, fmt.Errorf("refusing to append to existing audit log %s: %s", path, res.BreakString())
		}
		a.seq = res.Entries
		a.prevHash = res.Head
	} else if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	a.file = f
	a.w = f
	return a, nil
}

// Log appends one audit entry, chaining it to the previous entry's hash.
func (a *Audit) Log(e AuditEntry) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.seq++
	switch e.Action {
	case "http_request":
		a.requests++
	case "skipped_limit":
		a.skipped++
	}
	e.Seq = a.seq
	e.Time = a.Now().UTC().Format(time.RFC3339Nano)
	e.PrevHash = a.prevHash
	e.Hash = ""
	payload, err := json.Marshal(e)
	if err != nil {
		return
	}
	hash, err := auditEntryHash(payload)
	if err != nil {
		return
	}
	e.Hash = hash
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	if _, err := a.w.Write(append(b, '\n')); err != nil {
		return
	}
	a.prevHash = hash
}

// ChainHead returns the hash of the last logged entry (or the genesis hash
// when nothing has been logged yet).
func (a *Audit) ChainHead() string {
	if a == nil {
		return AuditGenesisHash
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.prevHash
}

// Requests returns the number of HTTP requests logged.
func (a *Audit) Requests() int {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.requests
}

// Skipped returns the number of requests skipped by limiter budgets.
func (a *Audit) Skipped() int {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.skipped
}

// Close closes the log file if Audit opened one.
func (a *Audit) Close() error {
	if a == nil || a.file == nil {
		return nil
	}
	return a.file.Close()
}

// auditEntryHash computes SHA-256 over the canonical JSON encoding of the
// entry object (all fields except "hash", sorted keys, no insignificant
// whitespace).
func auditEntryHash(rawEntry []byte) (string, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(rawEntry, &m); err != nil {
		return "", fmt.Errorf("canonicalize audit entry: %w", err)
	}
	delete(m, "hash")
	canonical, err := json.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("canonicalize audit entry: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// AuditBreak describes the first broken entry found during verification.
type AuditBreak struct {
	Line     int    `json:"line"`
	Seq      int    `json:"seq,omitempty"`
	Reason   string `json:"reason"`
	Expected string `json:"expected,omitempty"`
	Actual   string `json:"actual,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// AuditVerifyResult is the machine-readable result of audit log verification.
type AuditVerifyResult struct {
	Schema      string      `json:"schema"`
	Path        string      `json:"path,omitempty"`
	OK          bool        `json:"ok"`
	Entries     int         `json:"entries"`
	Head        string      `json:"head"`
	FirstBroken *AuditBreak `json:"first_broken,omitempty"`
}

// BreakString renders a short human-readable description of the first break.
func (r AuditVerifyResult) BreakString() string {
	if r.FirstBroken == nil {
		return "audit log is invalid"
	}
	b := r.FirstBroken
	s := fmt.Sprintf("line %d", b.Line)
	if b.Seq != 0 {
		s += fmt.Sprintf(" (seq %d)", b.Seq)
	}
	s += ": " + b.Reason
	if b.Detail != "" {
		s += ": " + b.Detail
	}
	if b.Expected != "" || b.Actual != "" {
		s += fmt.Sprintf(" (expected %s, got %s)", b.Expected, b.Actual)
	}
	return s
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func auditBreak(res *AuditVerifyResult, line, seq int, reason, expected, actual, detail string) AuditVerifyResult {
	res.OK = false
	res.FirstBroken = &AuditBreak{Line: line, Seq: seq, Reason: reason, Expected: expected, Actual: actual, Detail: detail}
	return *res
}

// VerifyAudit verifies a hash-chained JSONL audit log. It detects modified
// entries, reordering, removed leading/middle entries, and (when expectHead or
// expectCount is supplied) truncation of trailing entries. expectCount < 0 and
// an empty expectHead disable the corresponding tail checks.
func VerifyAudit(data []byte, expectHead string, expectCount int) AuditVerifyResult {
	res := AuditVerifyResult{Schema: "mcpmap.audit_verify/v1", Head: AuditGenesisHash}
	expectHead = strings.ToLower(strings.TrimSpace(expectHead))
	if len(bytes.TrimSpace(data)) == 0 {
		res.OK = true
		if expectCount >= 0 && expectCount != 0 {
			return auditBreak(&res, 1, 0, "count_mismatch", fmt.Sprintf("%d", expectCount), "0", "audit log is empty (possible truncation)")
		}
		if expectHead != "" && expectHead != AuditGenesisHash {
			return auditBreak(&res, 1, 0, "head_mismatch", expectHead, AuditGenesisHash, "audit log is empty (possible truncation)")
		}
		return res
	}
	lines := bytes.Split(data, []byte("\n"))
	// A single trailing newline is the normal JSONL terminator.
	if len(lines) > 0 && len(lines[len(lines)-1]) == 0 {
		lines = lines[:len(lines)-1]
	}
	prev := AuditGenesisHash
	for i, raw := range lines {
		lineNo := i + 1
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			return auditBreak(&res, lineNo, 0, "malformed_entry", "", "", "blank line in audit log")
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &fields); err != nil || fields == nil {
			return auditBreak(&res, lineNo, 0, "malformed_entry", "", "", "line is not a JSON object")
		}
		var e AuditEntry
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&e); err != nil {
			return auditBreak(&res, lineNo, 0, "malformed_entry", "", "", err.Error())
		}
		if _, ok := fields["prev_hash"]; !ok {
			return auditBreak(&res, lineNo, e.Seq, "missing_field", "prev_hash", "", "entry has no prev_hash")
		}
		if _, ok := fields["hash"]; !ok {
			return auditBreak(&res, lineNo, e.Seq, "missing_field", "hash", "", "entry has no hash (legacy or unchained log)")
		}
		if e.Seq != i+1 {
			return auditBreak(&res, lineNo, e.Seq, "seq_mismatch", fmt.Sprintf("%d", i+1), fmt.Sprintf("%d", e.Seq), "sequence number does not match entry position (deleted, duplicated or reordered entry)")
		}
		if !isLowerHex64(e.PrevHash) {
			return auditBreak(&res, lineNo, e.Seq, "malformed_entry", "64 lowercase hex chars", e.PrevHash, "invalid prev_hash")
		}
		if i == 0 && e.PrevHash != AuditGenesisHash {
			return auditBreak(&res, lineNo, e.Seq, "genesis_mismatch", AuditGenesisHash, e.PrevHash, "first entry must reference the fixed genesis hash (leading entry removed or log re-rooted)")
		}
		if i > 0 && e.PrevHash != prev {
			return auditBreak(&res, lineNo, e.Seq, "prev_hash_mismatch", prev, e.PrevHash, "prev_hash does not match the previous entry hash (entry removed, inserted or reordered)")
		}
		if !isLowerHex64(e.Hash) {
			return auditBreak(&res, lineNo, e.Seq, "malformed_entry", "64 lowercase hex chars", e.Hash, "invalid hash")
		}
		want, err := auditEntryHash(trimmed)
		if err != nil {
			return auditBreak(&res, lineNo, e.Seq, "malformed_entry", "", "", err.Error())
		}
		if e.Hash != want {
			return auditBreak(&res, lineNo, e.Seq, "hash_mismatch", want, e.Hash, "entry content was modified after logging")
		}
		prev = e.Hash
		res.Entries = i + 1
		res.Head = e.Hash
	}
	if expectCount >= 0 && res.Entries != expectCount {
		return auditBreak(&res, res.Entries+1, 0, "count_mismatch", fmt.Sprintf("%d", expectCount), fmt.Sprintf("%d", res.Entries), "entry count differs from expected count (possible truncation)")
	}
	if expectHead != "" && res.Head != expectHead {
		return auditBreak(&res, res.Entries+1, 0, "head_mismatch", expectHead, res.Head, "chain head differs from expected head (possible truncation or replacement)")
	}
	res.OK = true
	return res
}

// VerifyAuditFile verifies an audit log file on disk.
func VerifyAuditFile(path, expectHead string, expectCount int) (AuditVerifyResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return AuditVerifyResult{Schema: "mcpmap.audit_verify/v1", Path: path, Head: AuditGenesisHash}, err
	}
	res := VerifyAudit(data, expectHead, expectCount)
	res.Path = path
	return res, nil
}
