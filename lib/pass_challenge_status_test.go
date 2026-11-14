package lib

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/internal"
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
