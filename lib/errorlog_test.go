package lib

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/policy"
)

func errorLogServer(t *testing.T, includeStack bool) (*Server, *bytes.Buffer) {
	t.Helper()

	buf := new(bytes.Buffer)
	lg := slog.New(slog.NewJSONHandler(buf, nil))
	return &Server{
		policy: &policy.ParsedConfig{
			ErrorLog:       lg,
			ErrorLogConfig: &config.ErrorLog{IncludeStack: &includeStack},
		},
	}, buf
}

func decodeLogLine(t *testing.T, buf *bytes.Buffer) map[string]any {
	t.Helper()

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("wanted exactly one log line, got %d: %q", len(lines), buf.String())
	}

	record := map[string]any{}
	if err := json.Unmarshal([]byte(lines[0]), &record); err != nil {
		t.Fatalf("can't decode log line: %v", err)
	}
	return record
}

func TestLogServerError(t *testing.T) {
	srv, buf := errorLogServer(t, true)

	r := httptest.NewRequest("GET", "/.within.website/x/cmd/anubis/api/pass-challenge?id=abc123&redir=%2F", nil)
	r.Host = "ca.example.com"
	r.Header.Set("User-Agent", "test-agent")
	r.Header.Set("X-Real-IP", "203.0.113.7")

	srv.logServerError(r, 500, "oh no", "compressed-code", errors.New("store exploded"))

	record := decodeLogLine(t, buf)

	for key, want := range map[string]any{
		"status":       float64(500),
		"message":      "oh no",
		"code":         "compressed-code",
		"host":         "ca.example.com",
		"method":       "GET",
		"path":         "/.within.website/x/cmd/anubis/api/pass-challenge",
		"challenge_id": "abc123",
		"user_agent":   "test-agent",
		"x_real_ip":    "203.0.113.7",
	} {
		if got := record[key]; got != want {
			t.Errorf("%s: wanted %v, got %v", key, want, got)
		}
	}

	if got, ok := record["err"].(string); !ok || !strings.Contains(got, "store exploded") {
		t.Errorf("err: wanted the cause, got %v", record["err"])
	}

	if got, ok := record["stack"].(string); !ok || !strings.Contains(got, "TestLogServerError") {
		t.Errorf("stack: wanted the caller in the stack, got %v", record["stack"])
	}
}

func TestLogServerErrorDisabled(t *testing.T) {
	srv := &Server{policy: &policy.ParsedConfig{}}
	r := httptest.NewRequest("GET", "/", nil)

	srv.logServerError(r, 500, "oh no", "", errors.New("boom"))
	srv.logPanic(r, "boom")
}

func TestRespondWithStatusLogs5xxOnly(t *testing.T) {
	srv, buf := errorLogServer(t, false)
	r := httptest.NewRequest("GET", "/broken", nil)

	srv.respondWithStatus(httptest.NewRecorder(), r, "boom", "", 500)

	record := decodeLogLine(t, buf)
	if got := record["status"]; got != float64(500) {
		t.Fatalf("status: wanted 500, got %v", got)
	}
	if _, ok := record["stack"]; ok {
		t.Fatal("stack should be omitted when includeStack is false")
	}

	buf.Reset()
	srv.respondWithStatus(httptest.NewRecorder(), r, "denied", "", 403)
	if buf.Len() != 0 {
		t.Fatalf("4xx responses must not be logged to the error log: %q", buf.String())
	}
}

func TestServeHTTPLogsPanic(t *testing.T) {
	srv, buf := errorLogServer(t, false)

	defer func() {
		if recover() == nil {
			t.Fatal("expected ServeHTTP to re-throw the panic")
		}

		record := decodeLogLine(t, buf)
		if got, ok := record["panic"].(string); !ok || got == "" {
			t.Fatalf("panic: wanted a panic value, got %v", record["panic"])
		}
	}()

	r := httptest.NewRequest("GET", anubis.StaticPath+"/panic", nil)
	srv.ServeHTTP(httptest.NewRecorder(), r)
}

func TestServeHTTPDoesNotLogAbortHandler(t *testing.T) {
	srv, buf := errorLogServer(t, false)
	srv.mux = http.NewServeMux()
	srv.mux.HandleFunc("/", func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	})

	defer func() {
		if v := recover(); v != http.ErrAbortHandler {
			t.Fatalf("expected ErrAbortHandler to be re-thrown, got %v", v)
		}
		if buf.Len() != 0 {
			t.Fatalf("ErrAbortHandler must not be written to the error log: %q", buf.String())
		}
	}()

	r := httptest.NewRequest("GET", anubis.StaticPath+"abort", nil)
	srv.ServeHTTP(httptest.NewRecorder(), r)
}

func TestLogPanic(t *testing.T) {
	srv, buf := errorLogServer(t, true)

	r := httptest.NewRequest("POST", "/panic?id=def456", nil)
	srv.logPanic(r, "kaboom")

	record := decodeLogLine(t, buf)

	if got := record["panic"]; got != "kaboom" {
		t.Fatalf("panic: wanted kaboom, got %v", got)
	}
	if got := record["challenge_id"]; got != "def456" {
		t.Fatalf("challenge_id: wanted def456, got %v", got)
	}
	for _, key := range []string{"stack", "goroutines"} {
		if got, ok := record[key].(string); !ok || !strings.Contains(got, "TestLogPanic") {
			t.Errorf("%s: wanted test stack, got %v", key, record[key])
		}
	}

	buf.Reset()
	srv, buf = errorLogServer(t, false)
	srv.logPanic(r, "kaboom")

	record = decodeLogLine(t, buf)
	if _, ok := record["stack"]; ok {
		t.Fatal("stack should be omitted when includeStack is false")
	}
	if _, ok := record["goroutines"]; ok {
		t.Fatal("goroutines should be omitted when includeStack is false")
	}
}
