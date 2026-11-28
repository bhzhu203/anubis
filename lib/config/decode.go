package config

import (
	"bytes"
	"encoding/json"
	"io"

	"k8s.io/apimachinery/pkg/util/yaml"
)

// decodeRawYAML decodes one JSON document produced from YAML into out. When
// strict is true, fields that do not exist in the target struct are rejected
// instead of being silently ignored.
func decodeRawYAML(raw json.RawMessage, strict bool, out any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if strict {
		dec.DisallowUnknownFields()
	}
	return dec.Decode(out)
}

// decodeYAMLDocument reads a single YAML document from fin and decodes it into
// out, optionally rejecting unknown fields.
func decodeYAMLDocument(fin io.Reader, strict bool, out any) error {
	var raw json.RawMessage
	if err := yaml.NewYAMLToJSONDecoder(fin).Decode(&raw); err != nil {
		return err
	}
	return decodeRawYAML(raw, strict, out)
}
