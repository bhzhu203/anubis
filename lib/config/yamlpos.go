package config

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

const maxYAMLDocumentDepth = 200

// annotateUnknownFields adds YAML line numbers to a strict decoding error.
// encoding/json only names the offending field, so large policy files are hard
// to fix without the position. The document is walked separately against the
// target type to recover it.
func annotateUnknownFields(err error, data []byte, out any) error {
	if !isUnknownFieldError(err) {
		return err
	}

	docs, derr := yamlDocumentNodes(data)
	if derr != nil || len(docs) == 0 {
		return err
	}

	return annotateUnknownFieldsInNode(err, docs[0], out)
}

func annotateUnknownFieldsInNode(err error, node *yaml.Node, out any) error {
	if !isUnknownFieldError(err) || node == nil || out == nil {
		return err
	}

	var found []unknownField
	walkYAMLNode(node, reflect.TypeOf(out), 0, func(key *yaml.Node, name string) {
		found = append(found, unknownField{name: name, line: key.Line, column: key.Column})
	})
	if len(found) == 0 {
		return err
	}

	if len(found) == 1 {
		return fmt.Errorf("%w (yaml line %d, column %d)", err, found[0].line, found[0].column)
	}

	var sb strings.Builder
	for i, f := range found {
		if i > 0 {
			sb.WriteString("; ")
		}
		fmt.Fprintf(&sb, "line %d, column %d: %q", f.line, f.column, f.name)
	}

	return fmt.Errorf("%w (yaml %s)", err, sb.String())
}

func isUnknownFieldError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "unknown field ")
}

type unknownField struct {
	name   string
	line   int
	column int
}

func yamlDocumentNodes(data []byte) ([]*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))

	var nodes []*yaml.Node
	for {
		var node yaml.Node
		if err := dec.Decode(&node); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		nodes = append(nodes, &node)
	}

	return nodes, nil
}

func walkYAMLNode(node *yaml.Node, t reflect.Type, depth int, report func(*yaml.Node, string)) {
	if node == nil || t == nil || depth > maxYAMLDocumentDepth {
		return
	}

	for node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}

	if node.Kind == yaml.DocumentNode {
		for _, child := range node.Content {
			walkYAMLNode(child, t, depth+1, report)
		}
		return
	}

	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	if isYAMLLeafType(t) {
		return
	}

	switch t.Kind() {
	case reflect.Struct:
		if node.Kind != yaml.MappingNode {
			return
		}

		exact, folded := jsonFieldTypes(t)
		for i := 0; i+1 < len(node.Content); i += 2 {
			key, value := node.Content[i], node.Content[i+1]
			if key.Kind != yaml.ScalarNode {
				continue
			}

			if key.Value == "<<" {
				walkYAMLNode(value, t, depth+1, report)
				continue
			}

			ft, ok := exact[key.Value]
			if !ok {
				ft, ok = folded[strings.ToLower(key.Value)]
			}
			if !ok {
				report(key, key.Value)
				continue
			}

			walkYAMLNode(value, ft, depth+1, report)
		}

	case reflect.Map:
		if node.Kind != yaml.MappingNode {
			return
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			walkYAMLNode(node.Content[i], t.Key(), depth+1, report)
			walkYAMLNode(node.Content[i+1], t.Elem(), depth+1, report)
		}

	case reflect.Slice, reflect.Array:
		if node.Kind != yaml.SequenceNode {
			return
		}
		for _, child := range node.Content {
			walkYAMLNode(child, t.Elem(), depth+1, report)
		}
	}
}

var (
	jsonUnmarshalerType = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()
	textUnmarshalerType = reflect.TypeOf((*encoding.TextUnmarshaler)(nil)).Elem()
	rawMessageType      = reflect.TypeOf(json.RawMessage(nil))
)

// isYAMLLeafType reports whether decoding should stop at t. Types with their
// own JSON decoding rules accept arbitrary input, so the field walk cannot say
// anything about their contents.
func isYAMLLeafType(t reflect.Type) bool {
	if t == nil || t == rawMessageType {
		return true
	}

	if t.Kind() == reflect.Interface {
		return true
	}

	if t.Implements(jsonUnmarshalerType) || reflect.PointerTo(t).Implements(jsonUnmarshalerType) {
		return true
	}

	return t.Implements(textUnmarshalerType) || reflect.PointerTo(t).Implements(textUnmarshalerType)
}

func jsonFieldTypes(t reflect.Type) (exact, folded map[string]reflect.Type) {
	exact = map[string]reflect.Type{}
	folded = map[string]reflect.Type{}

	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		if field.PkgPath != "" {
			continue
		}

		name := jsonTagName(field)
		if name == "-" {
			continue
		}

		if field.Anonymous && name == "" {
			et := field.Type
			for et.Kind() == reflect.Pointer {
				et = et.Elem()
			}

			if et.Kind() == reflect.Struct && !isYAMLLeafType(et) {
				embeddedExact, embeddedFolded := jsonFieldTypes(et)
				for k, v := range embeddedExact {
					if _, exists := exact[k]; !exists {
						exact[k] = v
					}
				}
				for k, v := range embeddedFolded {
					if _, exists := folded[k]; !exists {
						folded[k] = v
					}
				}
				continue
			}
		}

		if name == "" {
			name = field.Name
		}

		exact[name] = field.Type
		folded[strings.ToLower(name)] = field.Type
	}

	return exact, folded
}

func jsonTagName(field reflect.StructField) string {
	tag, ok := field.Tag.Lookup("json")
	if !ok {
		return ""
	}

	name, _, _ := strings.Cut(tag, ",")
	return name
}
