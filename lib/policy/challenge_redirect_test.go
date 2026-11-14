package policy

import (
	"errors"
	"net/http"
	"net/url"
	"testing"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/lib/config"
)

// TestPathCheckerChallengePageUsesRedirTarget ensures path rules evaluate the
// original request URL instead of the Anubis challenge page it is rendered on.
// Cookies are bound to the rule that issued the challenge, so evaluating the
// page path in subrequest auth mode issues a challenge that PassChallenge can
// never accept, which makes browsers loop forever.
func TestPathCheckerChallengePageUsesRedirTarget(t *testing.T) {
	tests := []struct {
		name           string
		regex          string
		urlPath        string
		xOriginalURI   string
		subRequestMode bool
		want           bool
	}{
		{
			name:           "subrequest mode evaluates redir target",
			regex:          "^/admin/.*",
			urlPath:        "/.within.website/?redir=" + url.QueryEscape("/admin/secret"),
			xOriginalURI:   "/.within.website/",
			subRequestMode: true,
			want:           true,
		},
		{
			name:           "subrequest mode does not match the challenge page path",
			regex:          `^/\.within\.website/?$`,
			urlPath:        "/.within.website/?redir=" + url.QueryEscape("/public/page"),
			xOriginalURI:   "/.within.website/",
			subRequestMode: true,
			want:           false,
		},
		{
			name:           "redir target wins over X-Original-Uri",
			regex:          "^/public/.*",
			urlPath:        "/.within.website/?redir=" + url.QueryEscape("/public/page"),
			xOriginalURI:   "/admin/secret",
			subRequestMode: true,
			want:           true,
		},
		{
			name:           "nested challenge page redirects are unwrapped",
			regex:          "^/admin/.*",
			urlPath:        "/.within.website/?redir=" + url.QueryEscape("/.within.website/?redir="+url.QueryEscape("/admin/secret")),
			subRequestMode: true,
			want:           true,
		},
		{
			name:           "absolute redir target",
			regex:          "^/admin/.*",
			urlPath:        "/.within.website/?redir=" + url.QueryEscape("https://example.com/admin/secret"),
			subRequestMode: true,
			want:           true,
		},
		{
			name:           "cross-origin redir target is not evaluated",
			regex:          "^/admin/.*",
			urlPath:        "/.within.website/?redir=" + url.QueryEscape("https://evil.example/admin/secret"),
			subRequestMode: true,
			want:           false,
		},
		{
			name:           "non-http redir fallback",
			regex:          `^/\.within\.website/?$`,
			urlPath:        "/.within.website/?redir=" + url.QueryEscape("javascript:alert(1)"),
			subRequestMode: true,
			want:           true,
		},
		{
			name:           "challenge page without redir keeps page path",
			regex:          `^/\.within\.website/?$`,
			urlPath:        "/.within.website/",
			subRequestMode: true,
			want:           true,
		},
		{
			name:           "malformed redir falls back to the page path",
			regex:          `^/\.within\.website/?$`,
			urlPath:        "/.within.website/?redir=" + url.QueryEscape("%zz"),
			subRequestMode: true,
			want:           true,
		},
		{
			name:           "redir outside the challenge page is ignored",
			regex:          "^/admin/.*",
			urlPath:        "/public/page?redir=" + url.QueryEscape("/admin/secret"),
			subRequestMode: false,
			want:           false,
		},
		{
			name:           "non-subrequest mode evaluates redir target",
			regex:          "^/admin/.*",
			urlPath:        "/.within.website/?redir=" + url.QueryEscape("/admin/secret"),
			subRequestMode: false,
			want:           true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pc, err := NewPathChecker(tt.regex, tt.subRequestMode)
			if err != nil {
				t.Fatalf("NewPathChecker() error: %v", err)
			}

			req, err := http.NewRequest(http.MethodGet, "http://example.com"+tt.urlPath, nil)
			if err != nil {
				t.Fatalf("http.NewRequest: %v", err)
			}
			if tt.xOriginalURI != "" {
				req.Header.Set("X-Original-Uri", tt.xOriginalURI)
			}

			got, err := pc.Check(req)
			if err != nil {
				t.Fatalf("Check() error: %v", err)
			}
			if got != tt.want {
				t.Errorf("Check() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCELChallengePageUsesRedirTarget(t *testing.T) {
	cc, err := NewCELChecker(&config.ExpressionOrList{Expression: `path == "/collection/foo"`}, newTestDNS(t), true)
	if err != nil {
		t.Fatalf("NewCELChecker() error: %v", err)
	}

	req, err := http.NewRequest(http.MethodGet, "http://example.com/.within.website/?redir="+url.QueryEscape("/collection/foo"), nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	req.Header.Set("X-Original-Uri", "/.within.website/")

	got, err := cc.Check(req)
	if err != nil {
		t.Fatalf("Check() error: %v", err)
	}
	if !got {
		t.Error("Check() = false, want true: path should resolve to the redir target")
	}
}

func TestValidateRequestPathChecksRedirTarget(t *testing.T) {
	pc := &ParsedConfig{SubrequestMode: true}

	for _, redir := range []string{"/../etc/passwd", "/foo/../bar", "/."} {
		req, err := http.NewRequest(http.MethodGet, "http://example.com/.within.website/?redir="+url.QueryEscape(redir), nil)
		if err != nil {
			t.Fatalf("http.NewRequest: %v", err)
		}
		if err := pc.ValidateRequestPath(req); !errors.Is(err, ErrInvalidRequestPath) {
			t.Errorf("ValidateRequestPath(redir=%q) = %v, want ErrInvalidRequestPath", redir, err)
		}
	}

	req, err := http.NewRequest(http.MethodGet, "http://example.com/.within.website/?redir="+url.QueryEscape("/safe/path"), nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	if err := pc.ValidateRequestPath(req); err != nil {
		t.Errorf("ValidateRequestPath(safe target) = %v, want nil", err)
	}
}

func TestPolicyTargetURLWithoutHostHeader(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "http://example.com/.within.website/?redir="+url.QueryEscape("https://www.yfn.de/"), nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	// nginx over HTTP/3 may not forward a Host header to the upstream.
	req.Host = ""

	target := policyTargetURL(req)
	if target == nil || target.Path != "/" {
		t.Fatalf("policyTargetURL() = %v, want path /", target)
	}
}

func TestPolicyTargetURLWithBasePrefix(t *testing.T) {
	old := anubis.BasePrefix
	anubis.BasePrefix = "/myapp"
	t.Cleanup(func() { anubis.BasePrefix = old })

	req, err := http.NewRequest(http.MethodGet, "http://example.com/myapp/.within.website/?redir="+url.QueryEscape("/admin"), nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}

	target := policyTargetURL(req)
	if target == nil || target.Path != "/admin" {
		t.Fatalf("policyTargetURL() = %v, want path /admin", target)
	}
}

func TestValidateRequestPathRejectsMalformedForwardedURI(t *testing.T) {
	pc := &ParsedConfig{SubrequestMode: true}

	req, err := http.NewRequest(http.MethodGet, "http://example.com/.within.website/", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	req.Header.Set("X-Forwarded-Uri", "http://[::1")

	if err := pc.ValidateRequestPath(req); !errors.Is(err, ErrInvalidRequestPath) {
		t.Errorf("ValidateRequestPath() = %v, want ErrInvalidRequestPath", err)
	}
}
