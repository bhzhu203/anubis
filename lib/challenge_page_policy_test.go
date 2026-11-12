package lib

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/TecharoHQ/anubis/lib/geoip/geoiptest"
)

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
