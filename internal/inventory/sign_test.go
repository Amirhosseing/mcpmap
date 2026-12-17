package inventory

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSignVerifyFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "inventory.json")
	if err := os.WriteFile(target, []byte("{\"schema\":\"mcpmap.inventory/v1\",\"assets\":[]}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	priv := filepath.Join(dir, "priv.pem")
	pub := filepath.Join(dir, "pub.pem")
	keyID, err := GenerateKeypair(priv, pub)
	if err != nil {
		t.Fatal(err)
	}
	if len(keyID) != 16 {
		t.Errorf("key id = %q", keyID)
	}
	if info, err := os.Stat(priv); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("private key mode = %o", info.Mode().Perm())
	}
	if _, err := GenerateKeypair(priv, pub); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Errorf("overwrite error = %v", err)
	}
	if _, err := GenerateKeypair("", ""); err == nil {
		t.Error("empty key paths should fail")
	}

	fixed := time.Date(2026, 12, 17, 1, 2, 3, 0, time.UTC)
	sig, err := SignFile(target, priv, "", fixed)
	if err != nil {
		t.Fatal(err)
	}
	if sig.Schema != SignatureSchema || sig.Algorithm != "ed25519" || sig.KeyID != keyID || sig.SignedAt != "2026-12-17T01:02:03Z" || sig.File != "inventory.json" || sig.SHA256 == "" || sig.Signature == "" {
		t.Errorf("signature = %+v", sig)
	}
	if _, err := os.Stat(SignaturePath(target)); err != nil {
		t.Errorf("default signature file missing: %v", err)
	}
	verified, err := VerifyFile(target, pub, "")
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if verified.SHA256 != sig.SHA256 || verified.KeyID != keyID {
		t.Errorf("verified = %+v", verified)
	}

	// Custom signature path and signing an audit log-shaped file (raw bytes).
	audit := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(audit, []byte("{\"seq\":1,\"action\":\"http_request\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	custom := filepath.Join(dir, "audit.sig")
	if _, err := SignFile(audit, priv, custom, fixed); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(audit, pub, custom); err != nil {
		t.Errorf("audit verify: %v", err)
	}

	// Wrong key, tampered file, missing signature and bad schema fail.
	otherPriv := filepath.Join(dir, "other.pem")
	otherPub := filepath.Join(dir, "other.pub")
	if _, err := GenerateKeypair(otherPriv, otherPub); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(target, otherPub, ""); err == nil || !strings.Contains(err.Error(), "key id") {
		t.Errorf("wrong key error = %v", err)
	}
	if err := os.WriteFile(target, []byte("{\"schema\":\"mcpmap.inventory/v1\",\"assets\":[]} \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(target, pub, ""); err == nil || !strings.Contains(err.Error(), "does not match signed digest") {
		t.Errorf("tampered file error = %v", err)
	}
	badSig := filepath.Join(dir, "bad.sig")
	if err := os.WriteFile(badSig, []byte(`{"schema":"other/v1"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(target, pub, badSig); err == nil || !strings.Contains(err.Error(), "unsupported signature schema") {
		t.Errorf("bad schema error = %v", err)
	}
	if _, err := VerifyFile(target, pub, filepath.Join(dir, "missing.sig")); err == nil {
		t.Error("missing signature should fail")
	}
	if _, err := SignFile(filepath.Join(dir, "missing.json"), priv, "", fixed); err == nil {
		t.Error("signing missing file should fail")
	}
}
