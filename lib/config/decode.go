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
	data, err := io.ReadAll(fin)
	if err != nil {
		return err
	}

	var raw json.RawMessage
	if err := yaml.NewYAMLToJSONDecoder(bytes.NewReader(data)).Decode(&raw); err != nil {
		return err
	}

	if err := decodeRawYAML(raw, strict, out); err != nil {
		if strict {
			return annotateUnknownFields(err, data, out)
		}
		return err
	}

	return nil
}
