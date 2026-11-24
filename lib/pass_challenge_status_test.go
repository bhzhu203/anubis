package lib

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/internal"
	"github.com/TecharoHQ/anubis/lib/config"
)

func TestChallengePageRejectsDotSegmentRedirect(t *testing.T) {
	srv := spawnAnubis(t, Options{Policy: loadPolicies(t, "testdata/zero_difficulty.yaml", 0)})
	ts := httptest.NewServer(internal.RemoteXRealIP(true, "tcp", srv))
	t.Cleanup(ts.Close)

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/.within.website/?redir="+url.QueryEscape("/../etc/passwd"), nil)
	if err != nil {
		t.Fatalf("can't make request: %v", err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")

	resp, err := httpClient(t).Do(req)
	if err != nil {
		t.Fatalf("can't do request: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wanted %d, got %d", http.StatusBadRequest, resp.StatusCode)
	}
}

func TestPassChallengeRejectsDotSegmentRedirect(t *testing.T) {
	srv := spawnAnubis(t, Options{Policy: loadPolicies(t, "testdata/zero_difficulty.yaml", 0)})
	ts := httptest.NewServer(internal.RemoteXRealIP(true, "tcp", srv))
	t.Cleanup(ts.Close)

	c := makeChallenge(t, ts, httpClient(t))

	q := url.Values{}
	q.Set("id", c.ID)
	q.Set("response", internal.SHA256sum(c.Challenge+"0"))
	q.Set("nonce", "0")
	q.Set("redir", "/../etc/passwd")
	q.Set("elapsedTime", "420")

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/.within.website/x/cmd/anubis/api/pass-challenge?"+q.Encode(), nil)
	if err != nil {
		t.Fatalf("can't make request: %v", err)
	}
	req.AddCookie(&http.Cookie{Name: srv.cookieName(anubis.TestCookieName), Value: c.ID})

	resp, err := httpClient(t).Do(req)
	if err != nil {
		t.Fatalf("can't do request: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wanted %d, got %d", http.StatusBadRequest, resp.StatusCode)
	}
}

func TestPassChallengeRejectsMissingFields(t *testing.T) {
	srv := spawnAnubis(t, Options{Policy: loadPolicies(t, "testdata/zero_difficulty.yaml", 0)})
	ts := httptest.NewServer(internal.RemoteXRealIP(true, "tcp", srv))
	t.Cleanup(ts.Close)

	c := makeChallenge(t, ts, httpClient(t))

	q := url.Values{}
	q.Set("id", c.ID)
	q.Set("redir", "/")

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/.within.website/x/cmd/anubis/api/pass-challenge?"+q.Encode(), nil)
	if err != nil {
		t.Fatalf("can't make request: %v", err)
	}
	req.AddCookie(&http.Cookie{Name: srv.cookieName(anubis.TestCookieName), Value: c.ID})

	resp, err := httpClient(t).Do(req)
	if err != nil {
		t.Fatalf("can't do request: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wanted %d, got %d", http.StatusBadRequest, resp.StatusCode)
	}
}

func replayPassChallenge(t *testing.T, srv *Server, id string, cookies ...*http.Cookie) *http.Response {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "/?redir=/&id="+id+"&nonce=0&elapsedTime=1&response="+internal.SHA256sum("replay"), nil)
	req.Header.Set("X-Real-IP", "192.0.2.1")
	req.Header.Set("User-Agent", "Mozilla/5.0")
	for _, ckie := range cookies {
		req.AddCookie(ckie)
	}

	rec := httptest.NewRecorder()
	srv.PassChallenge(rec, req)
	resp := rec.Result()
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func hasClearedCookie(resp *http.Response, name string) bool {
	for _, ckie := range resp.Cookies() {
		if ckie.Name == name && ckie.Value == "" && ckie.MaxAge < 0 {
			return true
		}
	}
	return false
}

func TestSpentChallengeRedirectsToChallengePage(t *testing.T) {
	srv := spawnAnubis(t, Options{Next: http.NewServeMux(), Policy: loadPolicies(t, "testdata/zero_difficulty.yaml", 0)})
	srv.policy.PassChallenge = &config.PassChallengeConfig{InvalidChallengeStatus: config.InvalidChallengeStatusRedirect}
	ts := httptest.NewServer(internal.RemoteXRealIP(true, "tcp", srv))
	t.Cleanup(ts.Close)

	cli := httpClient(t)
	c := makeChallenge(t, ts, cli)
	first := handleChallengeZeroDifficulty(t, ts, cli, c)
	_ = first.Body.Close()
	if first.StatusCode != http.StatusFound {
		t.Fatalf("wanted first pass %d, got %d", http.StatusFound, first.StatusCode)
	}

	resp := replayPassChallenge(t, srv, c.ID, &http.Cookie{Name: srv.cookieName(anubis.TestCookieName), Value: c.ID})

	if resp.StatusCode != http.StatusFound {
		t.Fatalf("wanted %d, got %d", http.StatusFound, resp.StatusCode)
	}
	want := "/.within.website/?redir=" + url.QueryEscape("/")
	if loc := resp.Header.Get("Location"); loc != want {
		t.Fatalf("wanted Location %q, got %q", want, loc)
	}

	if !hasClearedCookie(resp, srv.cookieName(anubis.CookieName)) {
		t.Fatal("auth cookie was not cleared")
	}
	if !hasClearedCookie(resp, srv.cookieName(anubis.TestCookieName)) {
		t.Fatal("verification cookie was not cleared")
	}
}

func TestSpentChallengeWithValidAuthCookieRedirectsToTarget(t *testing.T) {
	srv := spawnAnubis(t, Options{Next: http.NewServeMux(), CookieExpiration: 10 * time.Minute, Policy: loadPolicies(t, "testdata/zero_difficulty.yaml", 0)})
	srv.policy.PassChallenge = &config.PassChallengeConfig{InvalidChallengeStatus: config.InvalidChallengeStatusRedirect}
	ts := httptest.NewServer(internal.RemoteXRealIP(true, "tcp", srv))
	t.Cleanup(ts.Close)

	cli := httpClient(t)
	c := makeChallenge(t, ts, cli)
	first := handleChallengeZeroDifficulty(t, ts, cli, c)
	_ = first.Body.Close()
	ckie := authCookie(srv, first)
	if ckie == nil {
		t.Fatal("first pass did not issue an auth cookie")
	}

	resp := replayPassChallenge(t, srv, c.ID,
		&http.Cookie{Name: srv.cookieName(anubis.TestCookieName), Value: c.ID},
		&http.Cookie{Name: ckie.Name, Value: ckie.Value},
	)

	if resp.StatusCode != http.StatusFound {
		t.Fatalf("wanted %d, got %d", http.StatusFound, resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "/" {
		t.Fatalf("wanted Location %q, got %q", "/", loc)
	}
	if hasClearedCookie(resp, srv.cookieName(anubis.CookieName)) {
		t.Fatal("a valid auth cookie must not be cleared")
	}
}

func TestUnknownChallengeRedirectsToChallengePage(t *testing.T) {
	srv := spawnAnubis(t, Options{Next: http.NewServeMux(), Policy: loadPolicies(t, "testdata/zero_difficulty.yaml", 0)})
	srv.policy.PassChallenge = &config.PassChallengeConfig{InvalidChallengeStatus: config.InvalidChallengeStatusRedirect}

	resp := replayPassChallenge(t, srv, "does-not-exist", &http.Cookie{Name: srv.cookieName(anubis.TestCookieName), Value: "does-not-exist"})

	if resp.StatusCode != http.StatusFound {
		t.Fatalf("wanted %d, got %d", http.StatusFound, resp.StatusCode)
	}
	want := "/.within.website/?redir=" + url.QueryEscape("/")
	if loc := resp.Header.Get("Location"); loc != want {
		t.Fatalf("wanted Location %q, got %q", want, loc)
	}
	if !hasClearedCookie(resp, srv.cookieName(anubis.CookieName)) {
		t.Fatal("auth cookie was not cleared")
	}
}
