package policy

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func errorLogConfig(fname, extra string) string {
	return fmt.Sprintf(`bots:
  - name: everyone
    user_agent_regex: .
    action: ALLOW
errorLog:
  enabled: true
  file: %q
%s`, fname, extra)
}

func TestParseConfigErrorLog(t *testing.T) {
	fname := filepath.Join(t.TempDir(), "errors.log")

	pc, err := ParseConfig(context.Background(), strings.NewReader(errorLogConfig(fname, "")), "test.yaml", 4, "info", false)
	if err != nil {
		t.Fatal(err)
	}

	if pc.ErrorLog == nil || pc.ErrorLogConfig == nil {
		t.Fatal("expected error log to be configured")
	}

	pc.ErrorLog.Error("test entry", "answer", 42)

	data, err := os.ReadFile(fname)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "test entry") {
		t.Fatalf("error log does not contain the test entry: %s", data)
	}
}

func TestParseConfigErrorLogDisabledByDefault(t *testing.T) {
	cfg := `bots:
  - name: everyone
    user_agent_regex: .
    action: ALLOW
`

	pc, err := ParseConfig(context.Background(), strings.NewReader(cfg), "test.yaml", 4, "info", false)
	if err != nil {
		t.Fatal(err)
	}

	if pc.ErrorLog != nil || pc.ErrorLogConfig != nil {
		t.Fatal("error log should stay disabled by default")
	}
}

func TestParseConfigErrorLogUnwritableFile(t *testing.T) {
	fname := filepath.Join(t.TempDir(), "missing", "errors.log")

	if _, err := ParseConfig(context.Background(), strings.NewReader(errorLogConfig(fname, "")), "test.yaml", 4, "info", false); err == nil {
		t.Fatal("expected an error when the error log file cannot be opened")
	}
}
