package lib

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/internal"
	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/policy"
	"github.com/golang-jwt/jwt/v5"
)

func ruleScopedServer(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "upstream")
	})
	pol := loadPolicies(t, "testdata/two_challenge_rules.yaml", 0)
	pol.PassChallenge = &config.PassChallengeConfig{RuleScopedCookies: bindingBool(true)}
	srv := spawnAnubis(t, Options{
		Next:             next,
		Policy:           pol,
		CookieExpiration: 5 * time.Minute,
	})
	ts := httptest.NewServer(internal.RemoteXRealIP(true, "tcp", srv))
	t.Cleanup(ts.Close)

	return srv, ts
}

func ruleForPath(t *testing.T, srv *Server, path string) *policy.Bot {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "http://example.com"+path, nil)
	req.Header.Set("X-Real-IP", "192.0.2.1")
	cr, rule, err := srv.check(req, slog.Default())
	if err != nil {
		t.Fatalf("check %q: %v", path, err)
	}
	if cr.Rule != config.RuleChallenge || rule == nil {
		t.Fatalf("path %q resolved to rule %q (%s), wanted a challenge rule", path, cr.Name, cr.Rule)
	}
	return rule
}

func tokenForRule(t *testing.T, srv *Server, rule *policy.Bot) string {
	t.Helper()

	token, err := srv.signJWT(jwt.MapClaims{
		"challenge":  "test-challenge",
		"method":     "fast",
		"policyRule": rule.Hash(),
		"action":     string(config.RuleChallenge),
	}, srv.opts.CookieExpiration)
	if err != nil {
		t.Fatalf("can't sign JWT: %v", err)
	}
	return token
}

func noRedirectClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func getWithCookies(t *testing.T, cli *http.Client, target string, cookies ...*http.Cookie) (*http.Response, string) {
	t.Helper()

	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		t.Fatalf("can't make request: %v", err)
	}
	for _, ckie := range cookies {
		req.AddCookie(ckie)
	}
	// Avoid the random "client does not support gzip" challenge rejection.
	req.Header.Set("Accept-Encoding", "gzip")

	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("can't do request: %v", err)
	}
	t.Cleanup(func() { resp.Body.Close() }) //nolint:errcheck

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("can't read body: %v", err)
	}
	return resp, string(body)
}

func clearedCookie(resp *http.Response, name string) bool {
	for _, ckie := range resp.Cookies() {
		if ckie.Name == name && ckie.MaxAge < 0 {
			return true
		}
	}
	return false
}

func TestRuleScopedCookiesDisabledByDefault(t *testing.T) {
	srv := spawnAnubis(t, Options{
		Next:   http.NewServeMux(),
		Policy: loadPolicies(t, "testdata/two_challenge_rules.yaml", 0),
	})

	legacy := srv.cookieName(anubis.CookieName)
	for _, path := range []string{"/collection/rings", "/shop/rings"} {
		rule := ruleForPath(t, srv, path)
		if got := srv.authCookieName(rule); got != legacy {
			t.Errorf("%s: by default auth cookies keep the upstream name %q, got %q", path, legacy, got)
		}
	}
}

func TestAuthCookiesAreScopedPerRule(t *testing.T) {
	srv, ts := ruleScopedServer(t)
	cli := noRedirectClient()

	collectionRule := ruleForPath(t, srv, "/collection/rings")
	shopRule := ruleForPath(t, srv, "/shop/rings")
	if collectionRule.Hash() == shopRule.Hash() {
		t.Fatal("test fixture rules must have different hashes")
	}

	collectionCookie := &http.Cookie{Name: srv.authCookieName(collectionRule), Value: tokenForRule(t, srv, collectionRule)}
	shopCookie := &http.Cookie{Name: srv.authCookieName(shopRule), Value: tokenForRule(t, srv, shopRule)}

	t.Run("cookie passes its own rule", func(t *testing.T) {
		for _, tt := range []struct {
			path   string
			cookie *http.Cookie
		}{
			{"/collection/rings", collectionCookie},
			{"/shop/rings", shopCookie},
		} {
			resp, body := getWithCookies(t, cli, ts.URL+tt.path, tt.cookie)
			if resp.StatusCode != http.StatusOK || body != "upstream" {
				t.Errorf("%s: wanted upstream, got status %d body %q", tt.path, resp.StatusCode, body)
			}
		}
	})

	t.Run("cookie for another rule does not satisfy or clear it", func(t *testing.T) {
		resp, body := getWithCookies(t, cli, ts.URL+"/shop/rings", collectionCookie)
		if resp.StatusCode != http.StatusOK || body == "upstream" {
			t.Fatalf("wanted a challenge page for the shop rule, got status %d body %q", resp.StatusCode, body)
		}
		if clearedCookie(resp, collectionCookie.Name) {
			t.Fatal("challenging the shop rule cleared the collection pass")
		}
	})

	t.Run("solved rules coexist", func(t *testing.T) {
		for _, path := range []string{"/collection/rings", "/shop/rings"} {
			resp, body := getWithCookies(t, cli, ts.URL+path, collectionCookie, shopCookie)
			if resp.StatusCode != http.StatusOK || body != "upstream" {
				t.Errorf("%s: wanted upstream with both passes, got status %d body %q", path, resp.StatusCode, body)
			}
		}
	})
}

func TestLegacyAuthCookieStillAccepted(t *testing.T) {
	srv, ts := ruleScopedServer(t)
	cli := noRedirectClient()

	collectionRule := ruleForPath(t, srv, "/collection/rings")
	legacyName := srv.cookieName(anubis.CookieName)
	legacyCookie := &http.Cookie{Name: legacyName, Value: tokenForRule(t, srv, collectionRule)}

	resp, body := getWithCookies(t, cli, ts.URL+"/collection/rings", legacyCookie)
	if resp.StatusCode != http.StatusOK || body != "upstream" {
		t.Fatalf("legacy cookie was not accepted, got status %d body %q", resp.StatusCode, body)
	}

	resp, body = getWithCookies(t, cli, ts.URL+"/shop/rings", legacyCookie)
	if resp.StatusCode != http.StatusOK || body == "upstream" {
		t.Fatalf("wanted a challenge page for the shop rule, got status %d body %q", resp.StatusCode, body)
	}
	if !clearedCookie(resp, legacyName) {
		t.Fatal("legacy cookie bound to another rule was not cleared")
	}
}

func TestPassChallengeScopesAuthCookieToRule(t *testing.T) {
	srv, ts := ruleScopedServer(t)
	cli := noRedirectClient()

	collectionRule := ruleForPath(t, srv, "/collection/rings")

	makeReq, err := http.NewRequest(http.MethodPost, ts.URL+"/.within.website/x/cmd/anubis/api/make-challenge?redir=%2Fcollection%2Frings", nil)
	if err != nil {
		t.Fatalf("can't make request: %v", err)
	}
	makeResp, err := cli.Do(makeReq)
	if err != nil {
		t.Fatalf("can't request challenge: %v", err)
	}
	defer makeResp.Body.Close() //nolint:errcheck

	var chall challengeResp
	if err := json.NewDecoder(makeResp.Body).Decode(&chall); err != nil {
		t.Fatalf("can't read challenge response: %v", err)
	}

	testCookieName := srv.cookieName(anubis.TestCookieName)
	var testCookie *http.Cookie
	for _, ckie := range makeResp.Cookies() {
		if strings.HasPrefix(ckie.Name, testCookieName) {
			testCookie = ckie
		}
	}
	if testCookie == nil {
		t.Fatal("make-challenge did not set the verification cookie")
	}

	q := url.Values{}
	q.Set("response", internal.SHA256sum(chall.Challenge+"0"))
	q.Set("nonce", "0")
	q.Set("redir", "/collection/rings")
	q.Set("elapsedTime", "420")
	q.Set("id", chall.ID)
	passReq, err := http.NewRequest(http.MethodGet, ts.URL+"/.within.website/x/cmd/anubis/api/pass-challenge?"+q.Encode(), nil)
	if err != nil {
		t.Fatalf("can't make request: %v", err)
	}
	passReq.AddCookie(testCookie)

	passResp, err := cli.Do(passReq)
	if err != nil {
		t.Fatalf("can't pass challenge: %v", err)
	}
	defer passResp.Body.Close() //nolint:errcheck

	if passResp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(passResp.Body)
		t.Fatalf("wanted %d from pass-challenge, got %d: %s", http.StatusFound, passResp.StatusCode, body)
	}

	wantName := srv.authCookieName(collectionRule)
	var issued *http.Cookie
	for _, ckie := range passResp.Cookies() {
		if ckie.Name == wantName {
			issued = ckie
		}
	}
	if issued == nil {
		t.Fatalf("pass-challenge did not issue the rule-scoped cookie %q", wantName)
	}
	if issued.Value == "" {
		t.Fatal("rule-scoped auth cookie has an empty value")
	}
}
