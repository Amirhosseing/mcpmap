package inventory

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// SignatureSchema identifies detached Ed25519 signatures produced by mcpmap.
	SignatureSchema = "mcpmap.signature/v1"
)

// Signature is a detached Ed25519 signature over a file's raw bytes.
type Signature struct {
	Schema    string `json:"schema"`
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"key_id"`
	SignedAt  string `json:"signed_at"`
	File      string `json:"file"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
}

// SignaturePath returns the default detached signature path (<file>.sig).
func SignaturePath(path string) string { return path + ".sig" }

// KeyID returns a short fingerprint of an Ed25519 public key.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// GenerateKeypair writes a new Ed25519 key pair as PEM files, refusing to
// overwrite existing key files.
func GenerateKeypair(privPath, pubPath string) (string, error) {
	if strings.TrimSpace(privPath) == "" || strings.TrimSpace(pubPath) == "" {
		return "", fmt.Errorf("both private and public key paths are required")
	}
	for _, p := range []string{privPath, pubPath} {
		if _, err := os.Stat(p); err == nil {
			return "", fmt.Errorf("refusing to overwrite existing key file %s", p)
		} else if !os.IsNotExist(err) {
			return "", err
		}
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	if err := writeKey(privPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		return "", err
	}
	if err := writeKey(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644); err != nil {
		return "", err
	}
	return KeyID(pub), nil
}

func writeKey(path string, data []byte, mode os.FileMode) error {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, mode)
}

// LoadPrivateKey loads an Ed25519 PKCS#8 PEM private key.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM block found", path)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an Ed25519 private key", path)
	}
	return priv, nil
}

// LoadPublicKey loads an Ed25519 PKIX PEM public key.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM block found", path)
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an Ed25519 public key", path)
	}
	return pub, nil
}

// SignFile signs the raw bytes of path and writes a detached signature file
// (default <path>.sig).
func SignFile(path, privPath, sigPath string, now time.Time) (Signature, error) {
	priv, err := LoadPrivateKey(privPath)
	if err != nil {
		return Signature{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Signature{}, err
	}
	if sigPath == "" {
		sigPath = SignaturePath(path)
	}
	sum := sha256.Sum256(data)
	pub := priv.Public().(ed25519.PublicKey)
	sig := Signature{
		Schema: SignatureSchema, Algorithm: "ed25519", KeyID: KeyID(pub),
		SignedAt: now.UTC().Format(time.RFC3339), File: filepath.Base(path),
		SHA256:    hex.EncodeToString(sum[:]),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)),
	}
	b, err := json.MarshalIndent(sig, "", "  ")
	if err != nil {
		return Signature{}, err
	}
	if err := writeKey(sigPath, append(b, '\n'), 0o644); err != nil {
		return Signature{}, err
	}
	return sig, nil
}

// VerifyFile verifies a detached signature against the current file bytes.
func VerifyFile(path, pubPath, sigPath string) (Signature, error) {
	pub, err := LoadPublicKey(pubPath)
	if err != nil {
		return Signature{}, err
	}
	if sigPath == "" {
		sigPath = SignaturePath(path)
	}
	raw, err := os.ReadFile(sigPath)
	if err != nil {
		return Signature{}, fmt.Errorf("read signature: %w", err)
	}
	var sig Signature
	if err := json.Unmarshal(raw, &sig); err != nil {
		return Signature{}, fmt.Errorf("parse signature: %w", err)
	}
	if sig.Schema != SignatureSchema {
		return Signature{}, fmt.Errorf("unsupported signature schema %q", sig.Schema)
	}
	if sig.Algorithm != "ed25519" {
		return Signature{}, fmt.Errorf("unsupported signature algorithm %q", sig.Algorithm)
	}
	if want := KeyID(pub); sig.KeyID != want {
		return Signature{}, fmt.Errorf("signature key id %q does not match public key %q", sig.KeyID, want)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Signature{}, err
	}
	sum := sha256.Sum256(data)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), sig.SHA256) {
		return Signature{}, fmt.Errorf("file sha256 does not match signed digest (file changed after signing)")
	}
	sigBytes, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil {
		return Signature{}, fmt.Errorf("decode signature: %w", err)
	}
	if !ed25519.Verify(pub, data, sigBytes) {
		return Signature{}, fmt.Errorf("ed25519 signature verification failed")
	}
	return sig, nil
}

// CheckKeyPair returns an error when the private and public key files do not
// belong to the same Ed25519 key pair.
func CheckKeyPair(privPath, pubPath string) error {
	priv, err := LoadPrivateKey(privPath)
	if err != nil {
		return err
	}
	pub, err := LoadPublicKey(pubPath)
	if err != nil {
		return err
	}
	if KeyID(priv.Public().(ed25519.PublicKey)) != KeyID(pub) {
		return fmt.Errorf("signing key %s does not match public key %s", privPath, pubPath)
	}
	return nil
}

// VerifyAndLoad verifies the detached signature for an inventory file and then
// loads it. Both signature verification and schema validation must succeed.
func VerifyAndLoad(path, pubPath, sigPath string) (Inventory, Signature, error) {
	sig, err := VerifyFile(path, pubPath, sigPath)
	if err != nil {
		return Inventory{}, Signature{}, fmt.Errorf("signature verification failed for %s: %w", path, err)
	}
	inv, err := Load(path)
	if err != nil {
		return Inventory{}, Signature{}, err
	}
	return inv, sig, nil
}

// SaveAndSign writes an inventory deterministically and then writes its
// detached Ed25519 signature (default <path>.sig).
func SaveAndSign(inv Inventory, path, privPath, sigPath string, now time.Time) (Signature, error) {
	if err := Save(inv, path); err != nil {
		return Signature{}, err
	}
	return SignFile(path, privPath, sigPath, now)
}
