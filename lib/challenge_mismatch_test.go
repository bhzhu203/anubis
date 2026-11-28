package lib

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/internal"
	"github.com/TecharoHQ/anubis/lib/challenge"
	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/store"
)

func mismatchServer(t *testing.T, mismatch *config.ChallengeMismatchConfig) (*Server, *httptest.Server) {
	t.Helper()

	srv := spawnAnubis(t, Options{
		Next:   http.NewServeMux(),
		Policy: loadPolicies(t, "./testdata/zero_difficulty.yaml", 0),
	})
	srv.policy.PassChallenge = &config.PassChallengeConfig{Mismatch: mismatch}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	return srv, ts
}

func submitChallenge(t *testing.T, srv *Server, chall challengeResp, ip, ua string, extra ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()

	q := url.Values{}
	q.Set("id", chall.ID)
	q.Set("nonce", "0")
	q.Set("elapsedTime", "1")
	q.Set("redir", "/")
	q.Set("response", internal.SHA256sum(chall.Challenge+"0"))

	req := httptest.NewRequest(http.MethodGet, "/.within.website/x/cmd/anubis/api/pass-challenge?"+q.Encode(), nil)
	req.Header.Set("X-Real-IP", ip)
	req.Header.Set("User-Agent", ua)
	req.AddCookie(&http.Cookie{Name: srv.cookieName(anubis.TestCookieName), Value: chall.ID})
	for _, ckie := range extra {
		req.AddCookie(ckie)
	}

	rec := httptest.NewRecorder()
	srv.PassChallenge(rec, req)
	return rec
}

func breakPolicyRuleHash(t *testing.T, srv *Server, id string) {
	t.Helper()

	j := store.JSON[challenge.Challenge]{Underlying: srv.store}
	chall, err := j.Get(context.Background(), "challenge:"+id)
	if err != nil {
		t.Fatalf("can't read stored challenge: %v", err)
	}
	chall.PolicyRuleHash = "other-rule"
	if err := j.Set(context.Background(), "challenge:"+id, chall, 30*time.Minute); err != nil {
		t.Fatalf("can't update stored challenge: %v", err)
	}
}

func responseCookie(resp *http.Response, name string) *http.Cookie {
	for _, ckie := range resp.Cookies() {
		if ckie.Name == name {
			return ckie
		}
	}
	return nil
}

func TestPolicyMismatchDefaultDeny(t *testing.T) {
	srv, ts := mismatchServer(t, nil)
	chall := issueChallengeRaw(t, ts, "192.0.2.1", "Mozilla/5.0")
	breakPolicyRuleHash(t, srv, chall.ID)

	rec := submitChallenge(t, srv, chall, "192.0.2.1", "Mozilla/5.0")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wanted %d, got %d", http.StatusForbidden, rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "" {
		t.Fatalf("default deny should not redirect, got %q", loc)
	}
	if ckie := responseCookie(rec.Result(), srv.cookieName(anubis.RuleRetryCookieName)); ckie != nil {
		t.Fatalf("default deny should not set a retry cookie, got %#v", ckie)
	}
}

func TestPolicyMismatchRechallengeOnce(t *testing.T) {
	srv, ts := mismatchServer(t, &config.ChallengeMismatchConfig{Action: config.ChallengeMismatchActionRechallenge})
	chall := issueChallengeRaw(t, ts, "192.0.2.1", "Mozilla/5.0")
	breakPolicyRuleHash(t, srv, chall.ID)

	rec := submitChallenge(t, srv, chall, "192.0.2.1", "Mozilla/5.0")
	if rec.Code != http.StatusFound {
		t.Fatalf("wanted %d, got %d", http.StatusFound, rec.Code)
	}
	if want, got := challengePageURL("/"), rec.Header().Get("Location"); got != want {
		t.Fatalf("Location = %q, wanted %q", got, want)
	}
	if authCookie(srv, rec.Result()) != nil {
		t.Fatal("rechallenge must not issue an auth cookie")
	}

	retryName := srv.cookieName(anubis.RuleRetryCookieName)
	ckie := responseCookie(rec.Result(), retryName)
	if ckie == nil {
		t.Fatalf("wanted %s cookie, got %#v", retryName, rec.Result().Cookies())
	}
	if !ckie.HttpOnly {
		t.Error("retry cookie must be HttpOnly")
	}
	if ckie.SameSite != http.SameSiteLaxMode {
		t.Errorf("SameSite = %v, wanted Lax", ckie.SameSite)
	}
	if ckie.Path != "/" {
		t.Errorf("Path = %q, wanted /", ckie.Path)
	}
	if ckie.Value == "" {
		t.Error("retry cookie must have a value")
	}
	if ttl := time.Until(ckie.Expires); ttl <= 0 || ttl > mismatchRechallengeTTL {
		t.Errorf("Expires in %v, wanted within (0, %v]", ttl, mismatchRechallengeTTL)
	}

	if stored := storedChallenge(t, srv, chall.ID); stored.Spent {
		t.Fatal("rechallenge must not spend the original challenge")
	}

	rec = submitChallenge(t, srv, chall, "192.0.2.1", "Mozilla/5.0",
		&http.Cookie{Name: retryName, Value: "1"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("second mismatch: wanted %d, got %d", http.StatusForbidden, rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "" {
		t.Fatalf("second mismatch should not redirect, got %q", loc)
	}
	if authCookie(srv, rec.Result()) != nil {
		t.Fatal("second mismatch must not issue an auth cookie")
	}
}

func TestPolicyMismatchRechallengeSkipsNonChallengeRules(t *testing.T) {
	srv, ts := mismatchServer(t, &config.ChallengeMismatchConfig{Action: config.ChallengeMismatchActionRechallenge})
	chall := issueChallengeRaw(t, ts, "192.0.2.1", "Mozilla/5.0")
	breakPolicyRuleHash(t, srv, chall.ID)

	for _, threshold := range srv.policy.Thresholds {
		threshold.Action = config.RuleDeny
	}

	rec := submitChallenge(t, srv, chall, "192.0.2.1", "Mozilla/5.0")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wanted %d, got %d", http.StatusForbidden, rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "" {
		t.Fatalf("non-challenge rules must not be retried, got %q", loc)
	}
}
