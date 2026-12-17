// Package probe implements the safe, rate-limited, read-only HTTP/MCP/A2A
// probing engine and its audit log.
package probe

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// AuditEntry is one line in the JSONL audit log.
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
}

// Audit is a mutex-protected JSONL audit logger.
type Audit struct {
	mu       sync.Mutex
	w        io.Writer
	file     *os.File
	seq      int
	requests int
	skipped  int
	Now      func() time.Time
}

// OpenAudit opens an audit log file (or stdout when path is "-").
func OpenAudit(path string, now func() time.Time) (*Audit, error) {
	if now == nil {
		now = time.Now
	}
	a := &Audit{Now: now}
	if path == "" || path == "-" {
		a.w = os.Stdout
		return a, nil
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	a.file = f
	a.w = f
	return a, nil
}

// Log appends one audit entry.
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
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	_, _ = a.w.Write(append(b, '\n'))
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
