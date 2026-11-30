package lib

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/internal"
	"github.com/TecharoHQ/anubis/lib/challenge"
)

func makeChallengeForTarget(t *testing.T, ts *httptest.Server, target string) challengeResp {
	t.Helper()

	req, err := http.NewRequest(http.MethodPost, ts.URL+"/.within.website/x/cmd/anubis/api/make-challenge?redir="+url.QueryEscape(target), nil)
	if err != nil {
		t.Fatalf("can't make challenge request: %v", err)
	}
	req.Header.Set("X-Real-IP", "192.0.2.1")
	req.Header.Set("User-Agent", "Mozilla/5.0")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("can't request challenge: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("make-challenge returned %d", resp.StatusCode)
	}

	var chall challengeResp
	if err := json.NewDecoder(resp.Body).Decode(&chall); err != nil {
		t.Fatalf("can't decode challenge: %v", err)
	}
	return chall
}

// TestMakeChallengeEvaluatesRedirectTarget covers reverse proxies and challenge
// pages that hand Anubis a full target in redir. Path and query rules must see
// that target at issuance, otherwise the challenge is issued for the wrong rule
// and cannot be redeemed for the page the client asked for.
func TestMakeChallengeEvaluatesRedirectTarget(t *testing.T) {
	srv := spawnAnubis(t, Options{Next: http.NewServeMux(), Policy: loadPolicies(t, "testdata/target_url.yaml", 0)})
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	const target = "/docs?preview=1"
	chall := makeChallengeForTarget(t, ts, target)

	stored := storedChallenge(t, srv, chall.ID)
	if stored.RedirectURL != target {
		t.Errorf("stored redirect target = %q, wanted %q", stored.RedirectURL, target)
	}
	if stored.Difficulty != 1 {
		t.Errorf("stored difficulty = %d, wanted 1 from the query challenge rule", stored.Difficulty)
	}
	if stored.Method != "fast" {
		t.Errorf("stored method = %q, wanted fast", stored.Method)
	}
}

func issueChallengeForHeaders(t *testing.T, ts *httptest.Server, headers map[string]string) challengeResp {
	t.Helper()

	req, err := http.NewRequest(http.MethodPost, ts.URL+"/.within.website/x/cmd/anubis/api/make-challenge?redir=%2F", nil)
	if err != nil {
		t.Fatalf("can't make challenge request: %v", err)
	}
	req.Header.Set("X-Real-IP", "192.0.2.1")
	req.Header.Set("User-Agent", "Mozilla/5.0")
	for name, value := range headers {
		req.Header.Set(name, value)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("can't request challenge: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("make-challenge returned %d", resp.StatusCode)
	}

	var chall challengeResp
	if err := json.NewDecoder(resp.Body).Decode(&chall); err != nil {
		t.Fatalf("can't decode challenge: %v", err)
	}
	return chall
}

func submitChallengeForHeaders(t *testing.T, srv *Server, chall challengeResp, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()

	q := url.Values{}
	q.Set("id", chall.ID)
	q.Set("nonce", "0")
	q.Set("elapsedTime", "1")
	q.Set("redir", "/")
	q.Set("response", internal.SHA256sum(chall.Challenge+"0"))

	req := httptest.NewRequest(http.MethodGet, "/.within.website/x/cmd/anubis/api/pass-challenge?"+q.Encode(), nil)
	req.Header.Set("X-Real-IP", "192.0.2.1")
	req.Header.Set("User-Agent", "Mozilla/5.0")
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	req.AddCookie(&http.Cookie{Name: srv.cookieName(anubis.TestCookieName), Value: chall.ID})

	rec := httptest.NewRecorder()
	srv.PassChallenge(rec, req)
	return rec
}

// TestChallengeWeightPinnedAtIssuance keeps the threshold that promised the
// challenge. WEIGH rules read request headers, and redemption requests carry
// different headers than the page request that issued the challenge. Without
// pinning, a weight change between the two would make the solved challenge
// mismatch the rule the client was challenged under.
func TestChallengeWeightPinnedAtIssuance(t *testing.T) {
	tests := []struct {
		name        string
		clearWeight bool
		want        int
	}{
		{name: "stored weight selects the issuing threshold", want: http.StatusFound},
		{name: "challenges without a stored weight use the redemption weight", clearWeight: true, want: http.StatusForbidden},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := spawnAnubis(t, Options{Next: http.NewServeMux(), Policy: loadPolicies(t, "testdata/weigh_challenge.yaml", 0)})
			ts := httptest.NewServer(srv)
			t.Cleanup(ts.Close)

			chall := issueChallengeForHeaders(t, ts, nil)
			stored := storedChallenge(t, srv, chall.ID)
			if stored.Weight == nil || *stored.Weight != 0 {
				t.Fatalf("stored weight = %v, wanted 0 from the light threshold", stored.Weight)
			}
			if stored.Difficulty != 0 {
				t.Fatalf("stored difficulty = %d, wanted 0 from the light threshold", stored.Difficulty)
			}

			if tt.clearWeight {
				setStoredChallenge(t, srv, chall.ID, func(c *challenge.Challenge) { c.Weight = nil })
			}

			rec := submitChallengeForHeaders(t, srv, chall, map[string]string{"X-Hefty": "yes"})
			if rec.Code != tt.want {
				t.Fatalf("wanted %d, got %d", tt.want, rec.Code)
			}
			if tt.want == http.StatusFound && authCookie(srv, rec.Result()) == nil {
				t.Fatal("accepted challenge did not issue an auth cookie")
			}
		})
	}
}
