package probe

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readAuditLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("audit line is not JSON: %v: %s", err, line)
		}
		out = append(out, m)
	}
	return out
}

func writeChainedAudit(t *testing.T, dir string, n int) (string, []byte) {
	t.Helper()
	path := filepath.Join(dir, "audit.jsonl")
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	a, err := OpenAudit(path, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		a.Log(AuditEntry{Action: "http_request", Method: "GET", URL: "http://127.0.0.1/x", Host: "127.0.0.1", Status: 200, Bytes: 10, DurationMS: 1, Note: "entry-" + string(rune('a'+i))})
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, data
}

func TestAuditHashChainFieldsAndVerify(t *testing.T) {
	dir := t.TempDir()
	path, data := writeChainedAudit(t, dir, 3)
	lines := readAuditLines(t, path)
	if len(lines) != 3 {
		t.Fatalf("lines = %d", len(lines))
	}
	prev := AuditGenesisHash
	for i, m := range lines {
		if m["prev_hash"] != prev {
			t.Errorf("entry %d prev_hash = %v, want %s", i+1, m["prev_hash"], prev)
		}
		h, _ := m["hash"].(string)
		if !isLowerHex64(h) {
			t.Errorf("entry %d hash = %q", i+1, h)
		}
		if int(m["seq"].(float64)) != i+1 {
			t.Errorf("entry %d seq = %v", i+1, m["seq"])
		}
		if _, ok := m["action"]; !ok {
			t.Errorf("entry %d missing legacy action field", i+1)
		}
		prev = h
	}
	res := VerifyAudit(data, "", -1)
	if !res.OK || res.Entries != 3 || res.Head != prev || res.FirstBroken != nil {
		t.Fatalf("verify = %+v", res)
	}
	fileRes, err := VerifyAuditFile(path, prev, 3)
	if err != nil || !fileRes.OK || fileRes.Path != path || fileRes.Entries != 3 {
		t.Fatalf("file verify = %+v err=%v", fileRes, err)
	}
	if _, err := VerifyAuditFile(filepath.Join(dir, "missing.jsonl"), "", -1); err == nil {
		t.Error("missing audit file should return error")
	}
	// Empty log is valid but reports the genesis head and zero entries.
	empty := VerifyAudit([]byte("\n"), "", -1)
	if !empty.OK || empty.Entries != 0 || empty.Head != AuditGenesisHash {
		t.Errorf("empty verify = %+v", empty)
	}
}

func TestAuditChainContinuesAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	for run := 0; run < 2; run++ {
		a, err := OpenAudit(path, func() time.Time { return now })
		if err != nil {
			t.Fatalf("open run %d: %v", run, err)
		}
		a.Log(AuditEntry{Action: "scan_start", Note: "run"})
		a.Log(AuditEntry{Action: "http_request", Method: "POST", URL: "http://127.0.0.1/mcp", Host: "127.0.0.1", Status: 200})
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	res := VerifyAudit(data, "", -1)
	if !res.OK || res.Entries != 4 {
		t.Fatalf("verify reopened log = %+v", res)
	}
	lines := readAuditLines(t, path)
	for i, m := range lines {
		if int(m["seq"].(float64)) != i+1 {
			t.Errorf("line %d seq = %v", i+1, m["seq"])
		}
	}
}

func TestAuditVerifyDetectsTampering(t *testing.T) {
	dir := t.TempDir()
	path, original := writeChainedAudit(t, dir, 4)
	origLines := strings.Split(strings.TrimSuffix(string(original), "\n"), "\n")
	if len(origLines) != 4 {
		t.Fatalf("expected 4 lines, got %d", len(origLines))
	}
	join := func(lines ...string) []byte { return []byte(strings.Join(lines, "\n") + "\n") }
	replaceInLine := func(line, old, new string) string {
		if !strings.Contains(line, old) {
			t.Fatalf("fixture line does not contain %q: %s", old, line)
		}
		return strings.Replace(line, old, new, 1)
	}
	res := VerifyAudit(original, "", -1)
	if !res.OK {
		t.Fatalf("original fixture should verify: %+v", res)
	}
	lastHash := res.Head

	cases := []struct {
		name       string
		data       []byte
		expectHead string
		expectCnt  int
		wantReason string
		wantLine   int
	}{
		{
			name:       "modified payload",
			data:       join(origLines[0], replaceInLine(origLines[1], "entry-b", "entry-X"), origLines[2], origLines[3]),
			expectCnt:  -1,
			wantReason: "hash_mismatch",
			wantLine:   2,
		},
		{
			name:       "modified seq",
			data:       join(origLines[0], replaceInLine(origLines[1], `"seq":2`, `"seq":9`), origLines[2], origLines[3]),
			expectCnt:  -1,
			wantReason: "seq_mismatch",
			wantLine:   2,
		},
		{
			name:       "reordered entries",
			data:       join(origLines[0], origLines[2], origLines[1], origLines[3]),
			expectCnt:  -1,
			wantReason: "seq_mismatch",
			wantLine:   2,
		},
		{
			name:       "leading entry removed",
			data:       join(origLines[1], origLines[2], origLines[3]),
			expectCnt:  -1,
			wantReason: "seq_mismatch",
			wantLine:   1,
		},
		{
			name:       "leading entry removed and renumbered",
			data:       join(strings.Replace(origLines[1], `"seq":2`, `"seq":1`, 1), origLines[2], origLines[3]),
			expectCnt:  -1,
			wantReason: "genesis_mismatch",
			wantLine:   1,
		},
		{
			name:       "middle entry removed",
			data:       join(origLines[0], origLines[2], origLines[3]),
			expectCnt:  -1,
			wantReason: "seq_mismatch",
			wantLine:   2,
		},
		{
			name:       "middle entry removed and renumbered",
			data:       join(origLines[0], strings.Replace(origLines[2], `"seq":3`, `"seq":2`, 1), origLines[3]),
			expectCnt:  -1,
			wantReason: "prev_hash_mismatch",
			wantLine:   2,
		},
		{
			name:       "modified prev_hash",
			data:       join(origLines[0], replaceInLine(origLines[1], `"prev_hash":"`+mustField(t, origLines[1], "prev_hash"), `"prev_hash":"`+strings.Repeat("a", 64)), origLines[2], origLines[3]),
			expectCnt:  -1,
			wantReason: "prev_hash_mismatch",
			wantLine:   2,
		},
		{
			name:       "modified hash format",
			data:       join(replaceInLine(origLines[0], `"hash":"`, `"hash":"zz`), origLines[1], origLines[2], origLines[3]),
			expectCnt:  -1,
			wantReason: "malformed_entry",
			wantLine:   1,
		},
		{
			name:       "missing hash field",
			data:       join(`{"seq":1,"time":"2026-12-22T10:00:00Z","action":"http_request","prev_hash":"`+AuditGenesisHash+`"}`, origLines[1], origLines[2], origLines[3]),
			expectCnt:  -1,
			wantReason: "missing_field",
			wantLine:   1,
		},
		{
			name:       "malformed json",
			data:       join(origLines[0], `{not json`, origLines[2], origLines[3]),
			expectCnt:  -1,
			wantReason: "malformed_entry",
			wantLine:   2,
		},
		{
			name:       "blank line",
			data:       join(origLines[0], "", origLines[2], origLines[3]),
			expectCnt:  -1,
			wantReason: "malformed_entry",
			wantLine:   2,
		},
		{
			name:       "tail truncated (no expectation)",
			data:       join(origLines[0], origLines[1], origLines[2]),
			expectCnt:  -1,
			wantReason: "",
			wantLine:   0,
		},
		{
			name:       "tail truncated (expected head)",
			data:       join(origLines[0], origLines[1], origLines[2]),
			expectHead: lastHash,
			expectCnt:  -1,
			wantReason: "head_mismatch",
			wantLine:   4,
		},
		{
			name:       "tail truncated (expected count)",
			data:       join(origLines[0], origLines[1], origLines[2]),
			expectCnt:  4,
			wantReason: "count_mismatch",
			wantLine:   4,
		},
		{
			name:       "empty log (expected head)",
			data:       []byte{},
			expectHead: lastHash,
			expectCnt:  -1,
			wantReason: "head_mismatch",
			wantLine:   1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := VerifyAudit(tc.data, tc.expectHead, tc.expectCnt)
			if tc.wantReason == "" {
				if !got.OK || got.Entries != 3 {
					t.Fatalf("expected valid truncated log without expectation, got %+v", got)
				}
				return
			}
			if got.OK || got.FirstBroken == nil {
				t.Fatalf("expected failure, got %+v", got)
			}
			if got.FirstBroken.Reason != tc.wantReason || got.FirstBroken.Line != tc.wantLine {
				t.Fatalf("first broken = %+v, want reason=%s line=%d", got.FirstBroken, tc.wantReason, tc.wantLine)
			}
			if !strings.Contains(got.BreakString(), tc.wantReason) {
				t.Errorf("BreakString = %q", got.BreakString())
			}
		})
	}
	_ = path
}

func mustField(t *testing.T, line, key string) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Fatal(err)
	}
	v, _ := m[key].(string)
	if v == "" {
		t.Fatalf("field %s missing in %s", key, line)
	}
	return v
}

func TestOpenAuditRejectsTamperedAndLegacyLogs(t *testing.T) {
	dir := t.TempDir()
	// Tampered existing log.
	path, data := writeChainedAudit(t, dir, 2)
	tampered := strings.Replace(string(data), "entry-a", "entry-Z", 1)
	if err := os.WriteFile(path, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAudit(path, nil); err == nil || !strings.Contains(err.Error(), "refusing to append") || !strings.Contains(err.Error(), "hash_mismatch") {
		t.Errorf("tampered open error = %v", err)
	}
	// Legacy unchained log (pre-v0.5 shape).
	legacy := filepath.Join(dir, "legacy.jsonl")
	if err := os.WriteFile(legacy, []byte(`{"seq":1,"time":"2026-12-17T00:00:00Z","action":"scan_start"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAudit(legacy, nil); err == nil || !strings.Contains(err.Error(), "missing_field") {
		t.Errorf("legacy open error = %v", err)
	}
	// Empty existing file is fine.
	empty := filepath.Join(dir, "empty.jsonl")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	a, err := OpenAudit(empty, nil)
	if err != nil {
		t.Fatalf("open empty: %v", err)
	}
	a.Log(AuditEntry{Action: "scan_start"})
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if res, err := VerifyAuditFile(empty, "", 1); err != nil || !res.OK {
		t.Errorf("empty->one verify = %+v err=%v", res, err)
	}
}
