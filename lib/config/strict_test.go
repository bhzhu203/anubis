package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	. "github.com/TecharoHQ/anubis/lib/config"
)

func loadConfig(t *testing.T, cfg string) error {
	t.Helper()

	_, err := Load(strings.NewReader(cfg), "test.yaml")
	return err
}

func TestStrictConfigParsing(t *testing.T) {
	tests := []struct {
		name    string
		cfg     string
		wantErr bool
	}{
		{
			name: "unknown field rejected by default",
			cfg: `
bots:
  - name: test
    action: CHALLENGE
    user_agent_regex: Mozilla
    usr_agent_regex: typo
`,
			wantErr: true,
		},
		{
			name: "unknown field rejected when explicitly strict",
			cfg: `
strictConfigParsing: true
bots:
  - name: test
    action: CHALLENGE
    user_agent_regex: Mozilla
    usr_agent_regex: typo
`,
			wantErr: true,
		},
		{
			name: "unknown field allowed when relaxed",
			cfg: `
strictConfigParsing: false
bots:
  - name: test
    action: CHALLENGE
    user_agent_regex: Mozilla
    usr_agent_regex: typo
`,
		},
		{
			name: "known fields accepted",
			cfg: `
bots:
  - name: test
    action: CHALLENGE
    user_agent_regex: Mozilla
`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := loadConfig(t, tt.cfg)
			if tt.wantErr {
				if err == nil {
					t.Fatal("wanted an error, got nil")
				}
				if !strings.Contains(err.Error(), `unknown field "usr_agent_regex"`) {
					t.Fatalf("wanted an unknown field error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestStrictConfigParsingImports(t *testing.T) {
	dir := t.TempDir()
	imported := filepath.Join(dir, "bots.yaml")
	if err := os.WriteFile(imported, []byte(`
- name: imported
  action: CHALLENGE
  user_agent_regex: Mozilla
  usr_agent_regex: typo
`), 0o644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		cfg     string
		wantErr bool
	}{
		{
			name: "imported file is strict by default",
			cfg: `
bots:
  - import: ` + imported + `
`,
			wantErr: true,
		},
		{
			name: "imported file follows the switch",
			cfg: `
strictConfigParsing: false
bots:
  - import: ` + imported + `
`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := loadConfig(t, tt.cfg)
			if tt.wantErr {
				if err == nil {
					t.Fatal("wanted an error, got nil")
				}
				if !strings.Contains(err.Error(), `unknown field "usr_agent_regex"`) {
					t.Fatalf("wanted an unknown field error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
