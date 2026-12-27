package schemacheck

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func TestInventorySchemaAndExample(t *testing.T) {
	root := repoRoot(t)
	schemaPath := filepath.Join(root, "schemas", "mcpmap.inventory.v1.schema.json")
	schemaBytes, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	// The published schema must be draft 2020-12 with the canonical $id.
	if !strings.Contains(string(schemaBytes), `"$schema": "https://json-schema.org/draft/2020-12/schema"`) {
		t.Errorf("schema is missing draft 2020-12 $schema declaration")
	}
	if !strings.Contains(string(schemaBytes), `"$id": "https://github.com/Amirhosseing/mcpmap/blob/main/schemas/mcpmap.inventory.v1.schema.json"`) {
		t.Errorf("schema $id does not match the published path")
	}
	examplePath := filepath.Join(root, "schemas", "examples", "passive-plan-inventory.json")
	if err := Validate(schemaPath, examplePath); err != nil {
		t.Fatalf("passive fixture inventory does not validate: %v", err)
	}
}

func TestValidatorKeywords(t *testing.T) {
	schema := `{
	  "$defs": {
	    "item": {"type": "object", "required": ["id"], "properties": {"id": {"type": "integer", "minimum": 1, "maximum": 5}}, "additionalProperties": false}
	  },
	  "type": "object",
	  "required": ["kind", "items"],
	  "properties": {
	    "kind": {"enum": ["a", "b"]},
	    "version": {"const": 1},
	    "name": {"type": ["string", "null"], "pattern": "^[a-z]+$", "minLength": 2},
	    "score": {"type": "number", "minimum": 0, "maximum": 10},
	    "items": {"type": "array", "items": {"$ref": "#/$defs/item"}},
	    "choice": {"anyOf": [{"type": "string"}, {"type": "integer"}]},
	    "exactly": {"oneOf": [{"type": "integer"}, {"minimum": 0}]},
	    "flag": {"type": "boolean"}
	  },
	  "additionalProperties": false
	}`
	valid := []string{
		`{"kind":"a","items":[]}`,
		`{"kind":"b","version":1,"name":"abc","score":5,"items":[{"id":1},{"id":5}],"choice":"x","exactly":-1,"flag":true}`,
		`{"kind":"a","name":null,"items":[{"id":2}]}`,
	}
	for _, doc := range valid {
		if err := ValidateBytes([]byte(schema), []byte(doc)); err != nil {
			t.Errorf("expected valid doc %s: %v", doc, err)
		}
	}
	invalid := []struct {
		doc  string
		want string
	}{
		{`{"items":[]}`, "missing required property \"kind\""},
		{`{"kind":"c","items":[]}`, "allowed enum"},
		{`{"kind":"a","version":2,"items":[]}`, "const"},
		{`{"kind":"a","name":"A","items":[]}`, "pattern"},
		{`{"kind":"a","name":"a","items":[]}`, "minLength"},
		{`{"kind":"a","score":11,"items":[]}`, "maximum"},
		{`{"kind":"a","score":-1,"items":[]}`, "minimum"},
		{`{"kind":"a","items":[{"id":0}]}`, "minimum"},
		{`{"kind":"a","items":[{"id":1.5}]}`, "expected type integer"},
		{`{"kind":"a","items":[{"id":1,"extra":true}]}`, "unexpected property \"extra\""},
		{`{"kind":"a","items":[],"extra":true}`, "unexpected property \"extra\""},
		{`{"kind":"a","items":[],"choice":true}`, "anyOf"},
		{`{"kind":"a","items":[],"exactly":2}`, "oneOf"},
		{`{"kind":"a","items":[],"flag":"yes"}`, "expected type boolean"},
		{`{"kind":"a","items":{},}`, "parse document"},
		{`{"kind":"a","items":[]} {"kind":"b"}`, "parse document"},
	}
	for _, tc := range invalid {
		err := ValidateBytes([]byte(schema), []byte(tc.doc))
		if err == nil {
			t.Errorf("expected invalid doc %s to fail", tc.doc)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("doc %s error = %v, want substring %q", tc.doc, err, tc.want)
		}
	}
	// Typed additionalProperties (map values).
	mapSchema := `{"type":"object","properties":{"known":{"type":"string"}},"additionalProperties":{"type":"integer"}}`
	if err := ValidateBytes([]byte(mapSchema), []byte(`{"known":"x","other":3}`)); err != nil {
		t.Errorf("typed additionalProperties rejected valid doc: %v", err)
	}
	if err := ValidateBytes([]byte(mapSchema), []byte(`{"known":"x","other":"no"}`)); err == nil {
		t.Error("typed additionalProperties accepted invalid value")
	}
	if err := ValidateBytes([]byte(`{"type":"object"}`), []byte(`[]`)); err == nil {
		t.Error("type object accepted array")
	}
	if err := ValidateBytes([]byte(`not json`), []byte(`{}`)); err == nil {
		t.Error("invalid schema accepted")
	}
	if err := ValidateBytes([]byte(`{"$ref":"#/$defs/missing"}`), []byte(`{}`)); err == nil {
		t.Error("unresolved $ref accepted")
	}
}

func TestInventorySchemaRejectsUnknownFields(t *testing.T) {
	root := repoRoot(t)
	schemaPath := filepath.Join(root, "schemas", "mcpmap.inventory.v1.schema.json")
	bad := `{"schema":"mcpmap.inventory/v1","assets":[],"unexpected":true}`
	if err := ValidateBytes(mustRead(t, schemaPath), []byte(bad)); err == nil {
		t.Fatal("schema accepted an unknown top-level field")
	}
	badEnum := `{"schema":"mcpmap.inventory/v1","assets":[{"id":"asset:0123456789ab","url":"https://x.test/mcp","host":"x.test","scheme":"https","kind":"mcp","state":"made_up"}]}`
	if err := ValidateBytes(mustRead(t, schemaPath), []byte(badEnum)); err == nil {
		t.Fatal("schema accepted an invalid asset state")
	}
	empty := `{"schema":"mcpmap.inventory/v1","assets":null}`
	if err := ValidateBytes(mustRead(t, schemaPath), []byte(empty)); err != nil {
		t.Fatalf("schema rejected empty inventory: %v", err)
	}
}

// TestInventorySchemaAdditiveV06Fields validates the additive v0.6 fields
// (sources, tls.chain[], tls.chain_valid, tls.issues[]) and that the schema
// still rejects malformed values and unknown properties.
func TestInventorySchemaAdditiveV06Fields(t *testing.T) {
	root := repoRoot(t)
	schema := mustRead(t, filepath.Join(root, "schemas", "mcpmap.inventory.v1.schema.json"))
	sha := strings.Repeat("ab", 32)
	valid := `{
	  "schema": "mcpmap.inventory/v1",
	  "generated_at": "2026-12-27T00:00:00Z",
	  "engagement": "T",
	  "sources": ["passive:fixture", "import:shodan", "import:censys"],
	  "assets": [{
	    "id": "asset:0123456789ab",
	    "url": "https://mcp.example.test/mcp",
	    "host": "mcp.example.test",
	    "scheme": "https",
	    "port": 443,
	    "path": "/mcp",
	    "kind": "mcp",
	    "state": "reachable",
	    "status": 401,
	    "source": "censys+shodan",
	    "sources": ["censys", "shodan"],
	    "tls": {
	      "version": "TLS 1.3",
	      "cipher": "TLS_AES_128_GCM_SHA256",
	      "subject": "CN=mcp.example.test",
	      "issuer": "CN=Legacy Intermediate",
	      "dns_names": ["mcp.example.test"],
	      "not_before": "2026-12-26T00:00:00Z",
	      "not_after": "2027-12-27T00:00:00Z",
	      "sha256": "` + sha + `",
	      "self_signed": false,
	      "expired": false,
	      "hostname_valid": true,
	      "days_until_expiry": 365,
	      "leaf_key_type": "RSA",
	      "leaf_key_bits": 1024,
	      "leaf_signature_algorithm": "SHA1-RSA",
	      "chain": [
	        {"index": 0, "subject": "CN=mcp.example.test", "issuer": "CN=Legacy Intermediate", "dns_names": ["mcp.example.test"], "ip_addresses": ["203.0.113.10"], "not_before": "2026-12-26T00:00:00Z", "not_after": "2027-12-27T00:00:00Z", "key_type": "RSA", "key_bits": 1024, "signature_algorithm": "SHA1-RSA", "sha256": "` + sha + `", "is_ca": false, "self_signed": false, "signed_by_next": true, "issuer_of_next": false, "key_weak": true, "signature_weak": true, "days_until_expiry": 365},
	        {"index": 1, "subject": "CN=Legacy Intermediate", "issuer": "CN=Test Root", "not_before": "2026-12-26T00:00:00Z", "not_after": "2027-12-27T00:00:00Z", "key_type": "RSA", "key_bits": 2048, "signature_algorithm": "SHA256-RSA", "sha256": "` + sha + `", "is_ca": true, "self_signed": false, "expired": false, "not_yet_valid": false, "days_until_expiry": 365}
	      ],
	      "chain_valid": false,
	      "chain_order_ok": true,
	      "chain_verified_by": "not_trusted",
	      "issues": ["missing_intermediate", "weak_key", "weak_signature"]
	    }
	  }]
	}`
	if err := ValidateBytes(schema, []byte(valid)); err != nil {
		t.Fatalf("valid v0.6 inventory rejected: %v", err)
	}
	// Optional additive fields may be absent (older inventories remain valid).
	legacy := `{"schema":"mcpmap.inventory/v1","assets":[{"id":"asset:0123456789ab","url":"https://x.test/mcp","host":"x.test","scheme":"https","kind":"mcp","state":"reachable","tls":{"hostname_valid":true,"days_until_expiry":10}}]}`
	if err := ValidateBytes(schema, []byte(legacy)); err != nil {
		t.Fatalf("legacy inventory rejected: %v", err)
	}
	invalid := []struct {
		name, doc, want string
	}{
		{"bad sources type", `{"schema":"mcpmap.inventory/v1","sources":"shodan","assets":[]}`, "sources"},
		{"bad asset sources", `{"schema":"mcpmap.inventory/v1","assets":[{"id":"asset:0123456789ab","url":"https://x.test/mcp","host":"x.test","scheme":"https","kind":"mcp","state":"reachable","sources":[1]}]}`, "sources"},
		{"unknown tls field", `{"schema":"mcpmap.inventory/v1","assets":[{"id":"asset:0123456789ab","url":"https://x.test/mcp","host":"x.test","scheme":"https","kind":"mcp","state":"reachable","tls":{"hostname_valid":true,"days_until_expiry":1,"bogus":true}}]}`, "bogus"},
		{"bad chain cert sha", `{"schema":"mcpmap.inventory/v1","assets":[{"id":"asset:0123456789ab","url":"https://x.test/mcp","host":"x.test","scheme":"https","kind":"mcp","state":"reachable","tls":{"hostname_valid":true,"days_until_expiry":1,"chain":[{"index":0,"subject":"CN=x","issuer":"CN=x","not_before":"a","not_after":"b","sha256":"not-hex","is_ca":false,"self_signed":true,"days_until_expiry":1}]}}]}`, "pattern"},
		{"chain cert missing required", `{"schema":"mcpmap.inventory/v1","assets":[{"id":"asset:0123456789ab","url":"https://x.test/mcp","host":"x.test","scheme":"https","kind":"mcp","state":"reachable","tls":{"hostname_valid":true,"days_until_expiry":1,"chain":[{"index":0,"subject":"CN=x"}]}}]}`, "missing required property"},
		{"chain cert unknown field", `{"schema":"mcpmap.inventory/v1","assets":[{"id":"asset:0123456789ab","url":"https://x.test/mcp","host":"x.test","scheme":"https","kind":"mcp","state":"reachable","tls":{"hostname_valid":true,"days_until_expiry":1,"chain":[{"index":0,"subject":"CN=x","issuer":"CN=x","not_before":"a","not_after":"b","sha256":"` + sha + `","is_ca":false,"self_signed":true,"days_until_expiry":1,"pem":"x"}]}}]}`, "pem"},
		{"chain cert negative index", `{"schema":"mcpmap.inventory/v1","assets":[{"id":"asset:0123456789ab","url":"https://x.test/mcp","host":"x.test","scheme":"https","kind":"mcp","state":"reachable","tls":{"hostname_valid":true,"days_until_expiry":1,"chain":[{"index":-1,"subject":"CN=x","issuer":"CN=x","not_before":"a","not_after":"b","sha256":"` + sha + `","is_ca":false,"self_signed":true,"days_until_expiry":1}]}}]}`, "minimum"},
		{"issues wrong type", `{"schema":"mcpmap.inventory/v1","assets":[{"id":"asset:0123456789ab","url":"https://x.test/mcp","host":"x.test","scheme":"https","kind":"mcp","state":"reachable","tls":{"hostname_valid":true,"days_until_expiry":1,"issues":"weak_key"}}]}`, "issues"},
		{"chain_valid wrong type", `{"schema":"mcpmap.inventory/v1","assets":[{"id":"asset:0123456789ab","url":"https://x.test/mcp","host":"x.test","scheme":"https","kind":"mcp","state":"reachable","tls":{"hostname_valid":true,"days_until_expiry":1,"chain_valid":"yes"}}]}`, "chain_valid"},
	}
	for _, tc := range invalid {
		err := ValidateBytes(schema, []byte(tc.doc))
		if err == nil {
			t.Errorf("%s: expected validation error", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want substring %q", tc.name, err, tc.want)
		}
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}
