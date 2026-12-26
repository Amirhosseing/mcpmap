// Package schemacheck validates JSON documents against the subset of JSON
// Schema draft 2020-12 used by the repository's published schemas. It uses
// only the Go standard library and is intended for tests and offline checks.
//
// Supported keywords: $ref (local #/$defs/...), type (string or array),
// required, properties, additionalProperties (bool or schema), items, enum,
// const, pattern, minimum, maximum, minLength, anyOf and oneOf. Unknown
// keywords are ignored.
package schemacheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Validate reads a JSON Schema file and a JSON document and validates the
// document against the schema.
func Validate(schemaPath, docPath string) error {
	schemaBytes, err := os.ReadFile(schemaPath)
	if err != nil {
		return fmt.Errorf("read schema: %w", err)
	}
	docBytes, err := os.ReadFile(docPath)
	if err != nil {
		return fmt.Errorf("read document: %w", err)
	}
	return ValidateBytes(schemaBytes, docBytes)
}

// ValidateBytes validates a JSON document against a JSON Schema document.
func ValidateBytes(schemaBytes, docBytes []byte) error {
	var schemaAny any
	if err := decodeJSON(schemaBytes, &schemaAny); err != nil {
		return fmt.Errorf("parse schema: %w", err)
	}
	root, ok := schemaAny.(map[string]any)
	if !ok {
		return errors.New("schema must be a JSON object")
	}
	var doc any
	if err := decodeJSON(docBytes, &doc); err != nil {
		return fmt.Errorf("parse document: %w", err)
	}
	v := &validator{root: root}
	if errs := v.validate(root, doc, "$"); len(errs) > 0 {
		return errors.New("schema validation failed:\n  " + strings.Join(errs, "\n  "))
	}
	return nil
}

func decodeJSON(data []byte, out *any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("multiple JSON values in input")
		}
		return err
	}
	return nil
}

type validator struct {
	root map[string]any
}

func (v *validator) validate(schema any, value any, path string) []string {
	s, ok := schema.(map[string]any)
	if !ok {
		return []string{fmt.Sprintf("%s: schema node must be an object", path)}
	}
	var errs []string
	add := func(format string, args ...any) {
		errs = append(errs, path+": "+fmt.Sprintf(format, args...))
	}

	if ref, ok := s["$ref"].(string); ok {
		target, err := v.resolveRef(ref)
		if err != nil {
			add("%v", err)
		} else {
			errs = append(errs, v.validate(target, value, path)...)
		}
	}

	if ts, exists := s["type"]; exists {
		if !matchesType(ts, value) {
			add("expected type %s, got %s", describeType(ts), jsonType(value))
		}
	}

	if c, exists := s["const"]; exists && !jsonEqual(c, value) {
		add("value does not equal the required const")
	}

	if enum, ok := s["enum"].([]any); ok {
		matched := false
		for _, item := range enum {
			if jsonEqual(item, value) {
				matched = true
				break
			}
		}
		if !matched {
			add("value is not one of the allowed enum values")
		}
	}

	if str, ok := value.(string); ok {
		if pattern, ok := s["pattern"].(string); ok {
			re, err := regexp.Compile(pattern)
			if err != nil {
				add("invalid pattern %q: %v", pattern, err)
			} else if !re.MatchString(str) {
				add("string does not match pattern %q", pattern)
			}
		}
		if minLen, ok := s["minLength"].(float64); ok && float64(utf8.RuneCountInString(str)) < minLen {
			add("string length %d is less than minLength %v", utf8.RuneCountInString(str), minLen)
		}
	}

	if num, ok := value.(float64); ok {
		if min, ok := s["minimum"].(float64); ok && num < min {
			add("value %v is less than minimum %v", num, min)
		}
		if max, ok := s["maximum"].(float64); ok && num > max {
			add("value %v is greater than maximum %v", num, max)
		}
	}

	if arr, ok := value.([]any); ok {
		if items, exists := s["items"]; exists {
			for i, item := range arr {
				errs = append(errs, v.validate(items, item, fmt.Sprintf("%s[%d]", path, i))...)
			}
		}
	}

	if obj, ok := value.(map[string]any); ok {
		if required, ok := s["required"].([]any); ok {
			for _, req := range required {
				name, ok := req.(string)
				if !ok {
					continue
				}
				if _, present := obj[name]; !present {
					add("missing required property %q", name)
				}
			}
		}
		props, _ := s["properties"].(map[string]any)
		additional, hasAdditional := s["additionalProperties"]
		keys := make([]string, 0, len(obj))
		for key := range obj {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if sub, known := props[key]; known {
				errs = append(errs, v.validate(sub, obj[key], path+"."+key)...)
				continue
			}
			switch ap := additional.(type) {
			case bool:
				if hasAdditional && !ap {
					add("unexpected property %q (additionalProperties is false)", key)
				}
			case map[string]any:
				errs = append(errs, v.validate(ap, obj[key], path+"."+key)...)
			}
		}
	}

	if anyOf, ok := s["anyOf"].([]any); ok {
		matched := false
		for _, sub := range anyOf {
			if len(v.validate(sub, value, path)) == 0 {
				matched = true
				break
			}
		}
		if !matched {
			add("value does not match any anyOf subschema")
		}
	}
	if oneOf, ok := s["oneOf"].([]any); ok {
		count := 0
		for _, sub := range oneOf {
			if len(v.validate(sub, value, path)) == 0 {
				count++
			}
		}
		if count != 1 {
			add("value must match exactly one oneOf subschema (matched %d)", count)
		}
	}
	return errs
}

func (v *validator) resolveRef(ref string) (any, error) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, fmt.Errorf("unsupported $ref %q", ref)
	}
	var cur any = v.root
	for _, raw := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		part := strings.ReplaceAll(strings.ReplaceAll(raw, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("unresolved $ref %q", ref)
		}
		next, ok := m[part]
		if !ok {
			return nil, fmt.Errorf("unresolved $ref %q", ref)
		}
		cur = next
	}
	return cur, nil
}

func matchesType(spec any, value any) bool {
	switch t := spec.(type) {
	case string:
		return matchesOneType(t, value)
	case []any:
		for _, item := range t {
			if name, ok := item.(string); ok && matchesOneType(name, value) {
				return true
			}
		}
	}
	return false
}

func matchesOneType(name string, value any) bool {
	switch name {
	case "object":
		_, ok := value.(map[string]any)
		return ok
	case "array":
		_, ok := value.([]any)
		return ok
	case "string":
		_, ok := value.(string)
		return ok
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "number":
		_, ok := value.(float64)
		return ok
	case "integer":
		f, ok := value.(float64)
		return ok && math.Trunc(f) == f
	case "null":
		return value == nil
	}
	return false
}

func describeType(spec any) string {
	if name, ok := spec.(string); ok {
		return name
	}
	if list, ok := spec.([]any); ok {
		names := make([]string, 0, len(list))
		for _, item := range list {
			if name, ok := item.(string); ok {
				names = append(names, name)
			}
		}
		return strings.Join(names, "|")
	}
	return "unknown"
}

func jsonType(value any) string {
	switch value.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return fmt.Sprintf("%T", value)
	}
}

func jsonEqual(a, b any) bool {
	return reflect.DeepEqual(a, b)
}
