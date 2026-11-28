package lib

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/TecharoHQ/anubis/lib/geoip/geoiptest"
)

// TestCheckWarnsWhenOriginalURIHeaderIsMissing covers the fallback behavior: a
// subrequest-mode check without X-Original-Uri or X-Forwarded-Uri evaluates the
// Anubis endpoint instead of the protected request, so administrators get one
// warning per server telling them to forward the header.
func TestCheckWarnsWhenOriginalURIHeaderIsMissing(t *testing.T) {
	newServer := func(t *testing.T) *Server {
		t.Helper()
		ctx := geoiptest.WithMockGeoIP(t)
		pol, err := LoadPoliciesOrDefault(ctx, "./testdata/rule_change.yaml", 0, "info", true)
		if err != nil {
			t.Fatal(err)
		}
		if !pol.SubrequestMode {
			t.Fatal("test policy must enable subrequest mode")
		}
		return spawnAnubis(t, Options{Policy: pol})
	}

	runCheck := func(t *testing.T, srv *Server, lg *slog.Logger, headers map[string]string) {
		t.Helper()
		for range 2 {
			req := httptest.NewRequest(http.MethodGet, "/.within.website/x/cmd/anubis/api/check", nil)
			req.Header.Set("X-Real-IP", "192.0.2.1")
			for k, v := range headers {
				req.Header.Set(k, v)
			}
			if _, _, err := srv.check(req, lg); err != nil {
				t.Fatalf("check() error: %v", err)
			}
		}
	}

	t.Run("missing header warns once", func(t *testing.T) {
		srv := newServer(t)
		var buf bytes.Buffer
		lg := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

		runCheck(t, srv, lg, nil)

		if got := strings.Count(buf.String(), "original request URI was not forwarded"); got != 1 {
			t.Errorf("warning logged %d times, wanted 1; log output:\n%s", got, buf.String())
		}
	})

	t.Run("forwarded header is silent", func(t *testing.T) {
		srv := newServer(t)
		var buf bytes.Buffer
		lg := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

		runCheck(t, srv, lg, map[string]string{"X-Forwarded-Uri": "/new"})

		if strings.Contains(buf.String(), "original request URI was not forwarded") {
			t.Errorf("warning logged despite X-Forwarded-Uri; log output:\n%s", buf.String())
		}
	})
}

// TestCheckUsesRedirTargetOnChallengePage guards against the subrequest auth
// loop where the challenge page was evaluated under its own path rule instead
// of the rule for the protected path. The issued challenge would then carry a
// different rule hash than the one PassChallenge requires and be rejected
// forever.
func TestCheckUsesRedirTargetOnChallengePage(t *testing.T) {
	ctx := geoiptest.WithMockGeoIP(t)
	pol, err := LoadPoliciesOrDefault(ctx, "./testdata/rule_change.yaml", 0, "info", true)
	if err != nil {
		t.Fatal(err)
	}
	srv := spawnAnubis(t, Options{Policy: pol})

	lg := slog.New(slog.NewJSONHandler(io.Discard, nil))

	for _, tt := range []struct {
		name string
		url  string
		want string
	}{
		{
			name: "redir target is evaluated",
			url:  "/.within.website/?redir=" + url.QueryEscape("/new"),
			want: "bot/new-rule",
		},
		{
			name: "nested challenge page URL is unwrapped",
			url:  "/.within.website/?redir=" + url.QueryEscape("/.within.website/?redir="+url.QueryEscape("/old")),
			want: "bot/old-rule",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.url, nil)
			req.Header.Set("X-Real-IP", "192.0.2.1")

			cr, rule, err := srv.check(req, lg)
			if err != nil {
				t.Fatalf("check() error: %v", err)
			}
			if cr.Name != tt.want {
				t.Errorf("check() rule = %q, want %q", cr.Name, tt.want)
			}
			if rule == nil || rule.Name != tt.want[len("bot/"):] {
				t.Errorf("check() bot = %v, want %q", rule, tt.want[len("bot/"):])
			}
		})
	}
}
