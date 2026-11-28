package lib

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/internal"
	"github.com/TecharoHQ/anubis/lib/challenge"
	"github.com/TecharoHQ/anubis/lib/config"
)

const storedRedirectQuery = "?utm_source=newsletter&utm_campaign=spring%26sale+test"

func issueChallengeForRedirect(t *testing.T, srv *Server, redir, ip, ua string) *challenge.Challenge {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "/.within.website/?redir="+url.QueryEscape(redir), nil)
	req.Header.Set("X-Real-IP", ip)
	req.Header.Set("User-Agent", ua)

	lg := slog.Default()
	cr, rule, err := srv.check(req, lg)
	if err != nil {
		t.Fatalf("check failed: %v", err)
	}
	if cr.Rule != config.RuleChallenge {
		t.Fatalf("wanted a challenge rule, got %q", cr.Rule)
	}

	chall, err := srv.issueChallenge(context.Background(), req, lg, cr, rule)
	if err != nil {
		t.Fatalf("can't issue challenge: %v", err)
	}

	return chall
}

func submitChallengeWithRedirect(t *testing.T, srv *Server, chall *challenge.Challenge, redir, ip, ua string) *httptest.ResponseRecorder {
	t.Helper()

	q := url.Values{}
	q.Set("id", chall.ID)
	q.Set("nonce", "0")
	q.Set("elapsedTime", "1")
	q.Set("redir", redir)
	q.Set("response", internal.SHA256sum(chall.RandomData+"0"))

	req := httptest.NewRequest(http.MethodGet, "/.within.website/x/cmd/anubis/api/pass-challenge?"+q.Encode(), nil)
	req.Header.Set("X-Real-IP", ip)
	req.Header.Set("User-Agent", ua)
	req.AddCookie(&http.Cookie{Name: srv.cookieName(anubis.TestCookieName), Value: chall.ID})

	rec := httptest.NewRecorder()
	srv.PassChallenge(rec, req)
	return rec
}

func TestChallengeStoresRedirectTarget(t *testing.T) {
	srv := spawnAnubis(t, Options{Policy: loadPolicies(t, "./testdata/zero_difficulty.yaml", 0)})
	original := "https://example.com/product" + storedRedirectQuery

	chall := issueChallengeForRedirect(t, srv, original, "192.0.2.1", "Mozilla/5.0")

	if got := storedChallenge(t, srv, chall.ID).RedirectURL; got != original {
		t.Errorf("stored redirect target = %q, wanted %q", got, original)
	}
}

func TestPassChallengeUsesStoredRedirectTarget(t *testing.T) {
	srv := spawnAnubis(t, Options{Policy: loadPolicies(t, "./testdata/zero_difficulty.yaml", 0)})
	original := "https://example.com/product" + storedRedirectQuery

	chall := issueChallengeForRedirect(t, srv, original, "192.0.2.1", "Mozilla/5.0")

	rec := submitChallengeWithRedirect(t, srv, chall, "/", "192.0.2.1", "Mozilla/5.0")
	if rec.Code != http.StatusFound {
		t.Fatalf("wanted %d, got %d: %s", http.StatusFound, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != original {
		t.Errorf("Location = %q, wanted %q", got, original)
	}
	if !storedChallenge(t, srv, chall.ID).Spent {
		t.Error("accepted challenge must be spent")
	}
}

func TestPassChallengeFallsBackToClientRedirect(t *testing.T) {
	srv := spawnAnubis(t, Options{Policy: loadPolicies(t, "./testdata/zero_difficulty.yaml", 0)})
	original := "https://example.com/product" + storedRedirectQuery

	chall := issueChallengeForRedirect(t, srv, original, "192.0.2.1", "Mozilla/5.0")
	setStoredChallenge(t, srv, chall.ID, func(c *challenge.Challenge) {
		c.RedirectURL = ""
	})

	rec := submitChallengeWithRedirect(t, srv, chall, original, "192.0.2.1", "Mozilla/5.0")
	if rec.Code != http.StatusFound {
		t.Fatalf("wanted %d, got %d: %s", http.StatusFound, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != original {
		t.Errorf("Location = %q, wanted %q", got, original)
	}
}

// TestChallengeStoresRawRedirectTarget covers reverse proxies that place an
// unescaped URI into redir. The target's own '&' separators must be kept, and
// redemption must use the stored full target even if the client only submits
// the truncated part.
func TestChallengeStoresRawRedirectTarget(t *testing.T) {
	srv := spawnAnubis(t, Options{Policy: loadPolicies(t, "./testdata/zero_difficulty.yaml", 0)})
	original := "/product?utm_source=newsletter&utm_campaign=spring%26sale"

	req := httptest.NewRequest(http.MethodGet, "/.within.website/?redir="+original, nil)
	req.Header.Set("X-Real-IP", "192.0.2.1")
	req.Header.Set("User-Agent", "Mozilla/5.0")

	lg := slog.Default()
	cr, rule, err := srv.check(req, lg)
	if err != nil {
		t.Fatalf("check failed: %v", err)
	}
	chall, err := srv.issueChallenge(context.Background(), req, lg, cr, rule)
	if err != nil {
		t.Fatalf("can't issue challenge: %v", err)
	}

	if got := storedChallenge(t, srv, chall.ID).RedirectURL; got != original {
		t.Errorf("stored redirect target = %q, wanted %q", got, original)
	}

	rec := submitChallengeWithRedirect(t, srv, chall, "/product?utm_source=newsletter", "192.0.2.1", "Mozilla/5.0")
	if rec.Code != http.StatusFound {
		t.Fatalf("wanted %d, got %d: %s", http.StatusFound, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != original {
		t.Errorf("Location = %q, wanted %q", got, original)
	}
}

// TestChallengeRedirectTargetIgnoresApplicationRedirParam keeps embedded
// deployments working: an application URL such as /login?redir=/dashboard is
// not an Anubis challenge page, so its redir parameter must not become the
// challenge redirect target.
func TestChallengeRedirectTargetIgnoresApplicationRedirParam(t *testing.T) {
	srv := spawnAnubis(t, Options{Policy: loadPolicies(t, "./testdata/zero_difficulty.yaml", 0)})

	req := httptest.NewRequest(http.MethodGet, "/login?redir=/dashboard", nil)
	redir, source := srv.challengeRedirectTarget(req)
	if redir != "/login?redir=/dashboard" || source != "request_uri" {
		t.Errorf("challengeRedirectTarget() = (%q, %q), want (%q, %q)", redir, source, "/login?redir=/dashboard", "request_uri")
	}
}

func TestChallengeDoesNotStoreOversizedRedirect(t *testing.T) {
	srv := spawnAnubis(t, Options{Policy: loadPolicies(t, "./testdata/zero_difficulty.yaml", 0)})
	original := "https://example.com/product?q=" + strings.Repeat("a", maxStoredRedirect)

	if len(original) <= maxStoredRedirect {
		t.Fatalf("test redirect is %d bytes, wanted more than %d", len(original), maxStoredRedirect)
	}

	chall := issueChallengeForRedirect(t, srv, original, "192.0.2.1", "Mozilla/5.0")

	if got := storedChallenge(t, srv, chall.ID).RedirectURL; got != "" {
		t.Errorf("oversized redirect was stored: %q", got)
	}
}
