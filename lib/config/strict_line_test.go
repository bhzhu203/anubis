package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	. "github.com/TecharoHQ/anubis/lib/config"
)

func TestStrictConfigParsingReportsYAMLLine(t *testing.T) {
	tests := []struct {
		name string
		cfg  string
		want []string
	}{
		{
			name: "misindented weight adjust",
			cfg: "bots:\n" +
				"  - name: test\n" +
				"    action: WEIGH\n" +
				"    weight:\n" +
				"    adjust: 2\n",
			want: []string{`unknown field "adjust"`, "line 5", "column 5"},
		},
		{
			name: "unknown field in threshold challenge",
			cfg: "bots:\n" +
				"  - name: test\n" +
				"    action: ALLOW\n" +
				"    expression: \"true\"\n" +
				"thresholds:\n" +
				"  - name: test\n" +
				"    expression: \"true\"\n" +
				"    action: CHALLENGE\n" +
				"    challenge:\n" +
				"      algorithm: fast\n" +
				"      difficulty: 1\n" +
				"      bogus: true\n",
			want: []string{`unknown field "bogus"`, "line 12", "column 7"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(strings.NewReader(tt.cfg), "test.yaml")
			if err == nil {
				t.Fatal("wanted an error, got nil")
			}
			for _, want := range tt.want {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("wanted error to contain %q, got %v", want, err)
				}
			}
		})
	}
}

func TestStrictConfigParsingReportsLineInImportedFile(t *testing.T) {
	dir := t.TempDir()
	imported := filepath.Join(dir, "bots.yaml")
	content := "- name: first\n" +
		"  action: ALLOW\n" +
		"  expression: \"true\"\n" +
		"---\n" +
		"- name: second\n" +
		"  action: ALLOW\n" +
		"  expression: \"true\"\n" +
		"  bogus: true\n"
	if err := os.WriteFile(imported, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := "bots:\n  - import: " + imported + "\n"
	_, err := Load(strings.NewReader(cfg), "test.yaml")
	if err == nil {
		t.Fatal("wanted an error, got nil")
	}

	for _, want := range []string{`unknown field "bogus"`, "line 8", "column 3"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("wanted error to contain %q, got %v", want, err)
		}
	}
}
