package lib

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/internal"
	"github.com/TecharoHQ/anubis/lib/challenge"
	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/policy"
	"github.com/TecharoHQ/anubis/lib/store"
	"github.com/golang-jwt/jwt/v5"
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
	return submitChallengeProof(t, srv, chall, ip, ua, "0", internal.SHA256sum(chall.Challenge+"0"), extra...)
}

func submitChallengeProof(t *testing.T, srv *Server, chall challengeResp, ip, ua, nonce, response string, extra ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()

	q := url.Values{}
	q.Set("id", chall.ID)
	q.Set("nonce", nonce)
	q.Set("elapsedTime", "1")
	q.Set("redir", "/")
	q.Set("response", response)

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

func authClaims(t *testing.T, srv *Server, ckie *http.Cookie) jwt.MapClaims {
	t.Helper()

	token, err := jwt.ParseWithClaims(ckie.Value, jwt.MapClaims{}, srv.getTokenKeyfunc(), jwt.WithoutClaimsValidation(), jwt.WithStrictDecoding())
	if err != nil || !token.Valid {
		t.Fatalf("can't parse auth cookie: %v", err)
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		t.Fatalf("unexpected claims type %T", token.Claims)
	}
	return claims
}

func solvePrefix(t *testing.T, random string, zeros int) (nonce, response string) {
	t.Helper()

	want := strings.Repeat("0", zeros)
	for i := 0; i < 1_000_000; i++ {
		n := strconv.Itoa(i)
		resp := internal.SHA256sum(random + n)
		if strings.HasPrefix(resp, want) {
			return n, resp
		}
	}
	t.Fatalf("can't solve %d leading zeros within 1M attempts", zeros)
	return "", ""
}

func currentChallengeRule(t *testing.T, srv *Server) *policy.Bot {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header.Set("X-Real-IP", "192.0.2.1")
	req.Header.Set("User-Agent", "Mozilla/5.0")
	cr, rule, err := srv.check(req, slog.Default())
	if err != nil {
		t.Fatalf("check failed: %v", err)
	}
	if cr.Rule != config.RuleChallenge || rule == nil {
		t.Fatalf("wanted a challenge rule, got %q", cr.Rule)
	}
	return rule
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

func TestPolicyMismatchAcceptsIfNotHarder(t *testing.T) {
	tests := []struct {
		name              string
		currentDifficulty int
		storedDifficulty  int
	}{
		{name: "same difficulty", currentDifficulty: 0, storedDifficulty: 0},
		{name: "current rule easier", currentDifficulty: 1, storedDifficulty: 2},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, ts := mismatchServer(t, &config.ChallengeMismatchConfig{AcceptIfNotHarder: bindingBool(true)})
			for _, threshold := range srv.policy.Thresholds {
				if threshold.Challenge != nil {
					threshold.Challenge.Difficulty = tt.currentDifficulty
				}
			}
			rule := currentChallengeRule(t, srv)
			chall := issueChallengeRaw(t, ts, "192.0.2.1", "Mozilla/5.0")
			setStoredChallenge(t, srv, chall.ID, func(c *challenge.Challenge) {
				c.PolicyRuleHash = "other-rule"
				c.Difficulty = tt.storedDifficulty
			})
			// The stored challenge is authoritative, so the client must have
			// solved the difficulty it was issued with.
			nonce, response := solvePrefix(t, chall.Challenge, tt.storedDifficulty)

			rec := submitChallengeProof(t, srv, chall, "192.0.2.1", "Mozilla/5.0", nonce, response)
			if rec.Code != http.StatusFound {
				t.Fatalf("wanted %d, got %d", http.StatusFound, rec.Code)
			}

			ckie := authCookie(srv, rec.Result())
			if ckie == nil {
				t.Fatal("accepted mismatch must issue an auth cookie")
			}
			claims := authClaims(t, srv, ckie)
			if got, want := claims["policyRule"], rule.Hash(); got != want {
				t.Errorf("JWT policyRule = %v, wanted current rule hash %q", got, want)
			}
			if got, want := claims["action"], string(config.RuleChallenge); got != want {
				t.Errorf("JWT action = %v, wanted %q", got, want)
			}
			if !storedChallenge(t, srv, chall.ID).Spent {
				t.Error("accepted mismatch must spend the challenge")
			}
			if ckie := responseCookie(rec.Result(), srv.cookieName(anubis.RuleRetryCookieName)); ckie != nil {
				t.Error("accepted mismatch must not set a retry cookie")
			}
		})
	}
}

func TestPolicyMismatchAcceptsOnlyIfNotHarder(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Server, *challenge.Challenge)
	}{
		{
			name: "current rule is harder",
			mutate: func(srv *Server, _ *challenge.Challenge) {
				for _, threshold := range srv.policy.Thresholds {
					if threshold.Challenge != nil {
						threshold.Challenge.Difficulty = 2
					}
				}
			},
		},
		{
			name: "method changed",
			mutate: func(_ *Server, c *challenge.Challenge) {
				c.Method = "preact"
			},
		},
		{
			name: "metarefresh cannot satisfy proof of work",
			mutate: func(_ *Server, c *challenge.Challenge) {
				c.Method = "metarefresh"
			},
		},
		{
			name: "different proof of work method",
			mutate: func(_ *Server, c *challenge.Challenge) {
				c.Method = "slow"
			},
		},
		{
			name: "current rule needs an extension the challenge did not run",
			mutate: func(srv *Server, _ *challenge.Challenge) {
				for _, threshold := range srv.policy.Thresholds {
					if threshold.Challenge != nil {
						threshold.Challenge.Extensions = []string{"css-load"}
					}
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, ts := mismatchServer(t, &config.ChallengeMismatchConfig{AcceptIfNotHarder: bindingBool(true)})
			chall := issueChallengeRaw(t, ts, "192.0.2.1", "Mozilla/5.0")
			setStoredChallenge(t, srv, chall.ID, func(c *challenge.Challenge) {
				c.PolicyRuleHash = "other-rule"
				tt.mutate(srv, c)
			})

			rec := submitChallenge(t, srv, chall, "192.0.2.1", "Mozilla/5.0")
			if rec.Code != http.StatusForbidden {
				t.Fatalf("wanted %d, got %d", http.StatusForbidden, rec.Code)
			}
			if authCookie(srv, rec.Result()) != nil {
				t.Fatal("rejected mismatch must not issue an auth cookie")
			}
			if storedChallenge(t, srv, chall.ID).Spent {
				t.Fatal("rejected mismatch must not spend the challenge")
			}
		})
	}
}

func TestPolicyMismatchAcceptStillEnforcesBinding(t *testing.T) {
	srv, ts := mismatchServer(t, &config.ChallengeMismatchConfig{AcceptIfNotHarder: bindingBool(true)})
	srv.policy.PassChallenge.Binding = &config.ChallengeBindingConfig{
		Mode:           bindingMode(config.ChallengeBindingModeEnforce),
		Action:         bindingAction(config.ChallengeBindingActionDeny),
		CheckUserAgent: bindingBool(true),
		CheckIP:        bindingBool(false),
	}

	chall := issueChallengeRaw(t, ts, "192.0.2.1", "Mozilla/5.0")
	breakPolicyRuleHash(t, srv, chall.ID)

	rec := submitChallenge(t, srv, chall, "192.0.2.1", "Different/1.0")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wanted %d, got %d", http.StatusForbidden, rec.Code)
	}
	if !storedChallenge(t, srv, chall.ID).Spent {
		t.Fatal("accepted mismatch must reach binding enforcement")
	}
	if authCookie(srv, rec.Result()) != nil {
		t.Fatal("binding failure must not issue an auth cookie")
	}
}
