package lib

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/internal"
	"github.com/TecharoHQ/anubis/lib/challenge"
	"github.com/TecharoHQ/anubis/lib/policy"
)

func checkForHost(t *testing.T, srv *Server, host, ua string) (policy.CheckResult, *policy.Bot) {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
	req.Host = host
	req.Header.Set("X-Real-IP", "192.0.2.1")
	req.Header.Set("User-Agent", ua)

	cr, rule, err := srv.check(req, srv.logger)
	if err != nil {
		t.Fatalf("check() error: %v", err)
	}
	return cr, rule
}

// TestDomainRulesStackWithThresholds verifies that domain-bound rules are
// ordinary rules: WEIGH rules still accumulate, terminal rules still return
// first, and the thresholds see the combined weight.
func TestDomainRulesStackWithThresholds(t *testing.T) {
	tests := []struct {
		name           string
		host           string
		ua             string
		wantRule       string
		wantWeight     int
		wantDifficulty int
	}{
		{
			name:           "domain weight stacks with the global weight",
			host:           "shop.example.com",
			ua:             "Mozilla/5.0",
			wantRule:       "threshold/high",
			wantWeight:     35,
			wantDifficulty: 1,
		},
		{
			name:       "other hosts only get the global weight",
			host:       "www.example.com",
			ua:         "Mozilla/5.0",
			wantRule:   "threshold/low",
			wantWeight: 5,
		},
		{
			name:           "domain-only terminal rule wins",
			host:           "admin.example.com",
			ua:             "Mozilla/5.0",
			wantRule:       "bot/admin-challenge",
			wantWeight:     5,
			wantDifficulty: 3,
		},
		{
			name:       "exclude skips the rule on the excluded host",
			host:       "api.example.com",
			ua:         "EvilBot/1.0",
			wantRule:   "threshold/low",
			wantWeight: 0,
		},
		{
			name:       "exclude applies the rule on other hosts",
			host:       "www.example.com",
			ua:         "EvilBot/1.0",
			wantRule:   "bot/non-api-deny-bot",
			wantWeight: 0,
		},
	}

	srv := spawnAnubis(t, Options{Next: http.NewServeMux(), Policy: loadPolicies(t, "testdata/domain_rules.yaml", 0)})

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cr, rule := checkForHost(t, srv, tt.host, tt.ua)

			if cr.Name != tt.wantRule {
				t.Errorf("rule = %q, want %q", cr.Name, tt.wantRule)
			}
			if cr.Weight != tt.wantWeight {
				t.Errorf("weight = %d, want %d", cr.Weight, tt.wantWeight)
			}
			if rule == nil || rule.Challenge == nil {
				t.Fatalf("rule = %#v, want a challenge configuration", rule)
			}
			if rule.Challenge.Difficulty != tt.wantDifficulty {
				t.Errorf("difficulty = %d, want %d", rule.Challenge.Difficulty, tt.wantDifficulty)
			}
		})
	}
}

// TestDomainRulesChallengePageUsesRedirectHost covers forward auth deployments
// where the challenge page is served from PUBLIC_URL instead of the protected
// host. The redir target is the only reliable source for the domain.
func TestDomainRulesChallengePageUsesRedirectHost(t *testing.T) {
	srv := spawnAnubis(t, Options{Next: http.NewServeMux(), Policy: loadPolicies(t, "testdata/domain_rules.yaml", 0)})

	target := "https://shop.example.com/cart"
	req := httptest.NewRequest(http.MethodGet, "https://anubis.internal/.within.website/?redir="+url.QueryEscape(target), nil)
	req.Header.Set("X-Real-IP", "192.0.2.1")
	req.Header.Set("User-Agent", "Mozilla/5.0")

	cr, rule, err := srv.check(req, srv.logger)
	if err != nil {
		t.Fatalf("check() error: %v", err)
	}
	if cr.Name != "threshold/high" {
		t.Errorf("rule = %q, want threshold/high from the shop domain", cr.Name)
	}
	if cr.Weight != 35 {
		t.Errorf("weight = %d, want 35", cr.Weight)
	}
	if rule == nil || rule.Challenge == nil || rule.Challenge.Difficulty != 1 {
		t.Fatalf("rule = %#v, want difficulty 1", rule)
	}
}

func submitChallengeTo(t *testing.T, srv *Server, chall challengeResp, redir string) *httptest.ResponseRecorder {
	t.Helper()

	q := url.Values{}
	q.Set("id", chall.ID)
	q.Set("nonce", "0")
	q.Set("elapsedTime", "1")
	q.Set("redir", redir)
	q.Set("response", internal.SHA256sum(chall.Challenge+"0"))

	req := httptest.NewRequest(http.MethodGet, "/.within.website/x/cmd/anubis/api/pass-challenge?"+q.Encode(), nil)
	req.Header.Set("X-Real-IP", "192.0.2.1")
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.AddCookie(&http.Cookie{Name: srv.cookieName(anubis.TestCookieName), Value: chall.ID})

	rec := httptest.NewRecorder()
	srv.PassChallenge(rec, req)
	return rec
}

// TestChallengeHostPinnedAtRedemption makes sure the host recorded at issuance
// keeps selecting the same domain-scoped rule at redemption, even when the
// client-supplied redirect points at a host with a different policy.
func TestChallengeHostPinnedAtRedemption(t *testing.T) {
	tests := []struct {
		name      string
		clearHost bool
		want      int
	}{
		{name: "stored host keeps the issuing rule", want: http.StatusFound},
		{name: "challenges without a stored host use the redemption host", clearHost: true, want: http.StatusForbidden},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := spawnAnubis(t, Options{Next: http.NewServeMux(), Policy: loadPolicies(t, "testdata/domain_rules_challenge.yaml", 0)})
			ts := httptest.NewServer(srv)
			t.Cleanup(ts.Close)

			chall := makeChallengeForTarget(t, ts, "https://shop.example.com/")

			stored := storedChallenge(t, srv, chall.ID)
			if stored.Host != "shop.example.com" {
				t.Fatalf("stored host = %q, want shop.example.com", stored.Host)
			}

			// Drop the stored redirect so only the client's redir remains, and
			// optionally simulate a challenge issued before Host existed.
			setStoredChallenge(t, srv, chall.ID, func(c *challenge.Challenge) {
				c.RedirectURL = ""
				if tt.clearHost {
					c.Host = ""
				}
			})

			rec := submitChallengeTo(t, srv, chall, "https://other.example.com/")
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d", rec.Code, tt.want)
			}
			if gotCookie := authCookie(srv, rec.Result()) != nil; gotCookie != (tt.want == http.StatusFound) {
				t.Fatalf("auth cookie present = %v, want %v", gotCookie, tt.want == http.StatusFound)
			}
		})
	}
}
