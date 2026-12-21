package lib

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/policy"
	"github.com/golang-jwt/jwt/v5"
)

func testChallengeRule(method string, difficulty int, extensions ...string) *config.ChallengeRules {
	return &config.ChallengeRules{Algorithm: method, Difficulty: difficulty, Extensions: extensions}
}

func TestChallengeAtLeastAsHard(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		difficulty int
		extensions []string
		current    *config.ChallengeRules
		want       bool
	}{
		{name: "same difficulty", method: "fast", difficulty: 4, current: testChallengeRule("fast", 4), want: true},
		{name: "harder challenge satisfies an easier rule", method: "fast", difficulty: 6, current: testChallengeRule("fast", 4), want: true},
		{name: "easier challenge does not satisfy a harder rule", method: "fast", difficulty: 3, current: testChallengeRule("fast", 4), want: false},
		{name: "metarefresh satisfies metarefresh with the same wait", method: "metarefresh", difficulty: 5, current: testChallengeRule("metarefresh", 5), want: true},
		{name: "metarefresh wait is not skipped", method: "metarefresh", difficulty: 5, current: testChallengeRule("metarefresh", 10), want: false},
		{name: "metarefresh does not satisfy proof of work", method: "metarefresh", difficulty: 64, current: testChallengeRule("fast", 0), want: false},
		{name: "proof of work satisfies metarefresh", method: "fast", difficulty: 0, current: testChallengeRule("metarefresh", 10), want: true},
		{name: "fast does not satisfy slow", method: "fast", difficulty: 64, current: testChallengeRule("slow", 0), want: false},
		{name: "slow does not satisfy fast", method: "slow", difficulty: 64, current: testChallengeRule("fast", 0), want: false},
		{name: "any challenge satisfies a rule without requirements", method: "metarefresh", difficulty: 0, current: &config.ChallengeRules{}, want: true},
		{name: "empty challenge does not satisfy proof of work", method: "", difficulty: 0, current: testChallengeRule("fast", 0), want: false},
		{name: "superset of extensions", method: "fast", difficulty: 0, extensions: []string{"css-load", "other"}, current: testChallengeRule("fast", 0, "css-load"), want: true},
		{name: "missing required extension", method: "fast", difficulty: 0, current: testChallengeRule("fast", 0, "css-load"), want: false},
		{name: "no current rule", method: "fast", difficulty: 0, current: nil, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := challengeAtLeastAsHard(tt.method, tt.difficulty, tt.extensions, tt.current); got != tt.want {
				t.Errorf("challengeAtLeastAsHard(%q, %d, %v, %+v) = %v, want %v", tt.method, tt.difficulty, tt.extensions, tt.current, got, tt.want)
			}
		})
	}
}

func TestClaimsAuthorizeRule(t *testing.T) {
	rule := &policy.Bot{Name: "test-rule", Challenge: testChallengeRule("fast", 4)}

	tests := []struct {
		name   string
		claims jwt.MapClaims
		rule   *policy.Bot
		want   bool
	}{
		{
			name:   "strength satisfies the rule",
			claims: jwt.MapClaims{"method": "fast", "solvedDifficulty": float64(4), "policyRule": "stale"},
			rule:   rule,
			want:   true,
		},
		{
			name:   "strength below the rule",
			claims: jwt.MapClaims{"method": "fast", "solvedDifficulty": float64(3), "policyRule": rule.Hash()},
			rule:   rule,
			want:   false,
		},
		{
			name:   "json number difficulty",
			claims: jwt.MapClaims{"method": "fast", "solvedDifficulty": json.Number("5")},
			rule:   rule,
			want:   true,
		},
		{
			name:   "legacy token matching the rule hash",
			claims: jwt.MapClaims{"method": "fast", "policyRule": rule.Hash()},
			rule:   rule,
			want:   true,
		},
		{
			name:   "legacy token for another rule hash",
			claims: jwt.MapClaims{"method": "fast", "policyRule": "other"},
			rule:   rule,
			want:   false,
		},
		{
			name:   "solved extensions are carried over",
			claims: jwt.MapClaims{"method": "fast", "solvedDifficulty": float64(4), "solvedExtensions": []any{"css-load"}},
			rule:   &policy.Bot{Name: "ext-rule", Challenge: testChallengeRule("fast", 4, "css-load")},
			want:   true,
		},
		{name: "nil rule", claims: jwt.MapClaims{"solvedDifficulty": float64(1)}, rule: nil, want: false},
		{name: "rule without challenge", claims: jwt.MapClaims{"solvedDifficulty": float64(1)}, rule: &policy.Bot{Name: "no-challenge"}, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := claimsAuthorizeRule(tt.claims, tt.rule); got != tt.want {
				t.Errorf("claimsAuthorizeRule() = %v, want %v", got, tt.want)
			}
		})
	}
}

func tokenWithStrength(t *testing.T, srv *Server, method string, difficulty int, policyRule string, extensions []string) string {
	t.Helper()

	token, err := srv.signJWT(jwt.MapClaims{
		"challenge":        "test-challenge",
		"method":           method,
		"policyRule":       policyRule,
		"action":           string(config.RuleChallenge),
		"solvedDifficulty": difficulty,
		"solvedExtensions": extensions,
	}, time.Minute)
	if err != nil {
		t.Fatalf("can't sign JWT: %v", err)
	}
	return token
}

func policyBot(t *testing.T, srv *Server, name string) *policy.Bot {
	t.Helper()

	for i := range srv.policy.Bots {
		if srv.policy.Bots[i].Name == name {
			return &srv.policy.Bots[i]
		}
	}
	t.Fatalf("policy has no bot named %q", name)
	return nil
}

func TestFindAuthorizingAuthCookieByStrength(t *testing.T) {
	srv, _ := ruleScopedServer(t)
	collectionRule := ruleForPath(t, srv, "/collection/rings")
	shopRule := ruleForPath(t, srv, "/shop/rings")
	if collectionRule.Hash() == shopRule.Hash() {
		t.Fatal("test fixture rules must have different hashes")
	}

	requestWith := func(ckie *http.Cookie) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/shop/rings", nil)
		req.AddCookie(ckie)
		return req
	}

	collectionCookie := &http.Cookie{
		Name:  srv.authCookieName(collectionRule),
		Value: tokenWithStrength(t, srv, "fast", 0, collectionRule.Hash(), nil),
	}
	if ckie, _ := srv.findAuthorizingAuthCookie(requestWith(collectionCookie), shopRule); ckie == nil {
		t.Fatal("pass for another rule with equal strength was not accepted")
	}

	// Raising the shop difficulty keeps the rule hash but must invalidate the
	// weaker pass.
	policyBot(t, srv, "challenge-shop").Challenge = testChallengeRule("fast", 1)
	shopRule = ruleForPath(t, srv, "/shop/rings")
	if ckie, _ := srv.findAuthorizingAuthCookie(requestWith(collectionCookie), shopRule); ckie != nil {
		t.Fatal("weaker pass authorized a harder rule")
	}

	strongCookie := &http.Cookie{
		Name:  srv.authCookieName(collectionRule),
		Value: tokenWithStrength(t, srv, "fast", 1, collectionRule.Hash(), nil),
	}
	if ckie, _ := srv.findAuthorizingAuthCookie(requestWith(strongCookie), shopRule); ckie == nil {
		t.Fatal("pass with sufficient strength was not accepted")
	}

	legacyCookie := &http.Cookie{Name: srv.authCookieName(collectionRule), Value: tokenForRule(t, srv, collectionRule)}
	if ckie, _ := srv.findAuthorizingAuthCookie(requestWith(legacyCookie), shopRule); ckie != nil {
		t.Fatal("legacy token without strength claims bypassed the rule hash check")
	}
}

func TestRuleScopedCookiesReusePassByStrength(t *testing.T) {
	srv, ts := ruleScopedServer(t)
	cli := noRedirectClient()

	collectionRule := ruleForPath(t, srv, "/collection/rings")
	shopRule := ruleForPath(t, srv, "/shop/rings")
	if collectionRule.Hash() == shopRule.Hash() {
		t.Fatal("test fixture rules must have different hashes")
	}

	weak := &http.Cookie{
		Name:  srv.authCookieName(collectionRule),
		Value: tokenWithStrength(t, srv, "fast", 0, collectionRule.Hash(), nil),
	}

	resp, body := getWithCookies(t, cli, ts.URL+"/shop/rings", weak)
	if resp.StatusCode != http.StatusOK || body != "upstream" {
		t.Fatalf("pass with equal strength was not reused, got status %d body %q", resp.StatusCode, body)
	}

	policyBot(t, srv, "challenge-shop").Challenge = testChallengeRule("fast", 1)

	resp, body = getWithCookies(t, cli, ts.URL+"/shop/rings", weak)
	if body == "upstream" {
		t.Fatal("weaker pass was accepted by the harder shop rule")
	}
	if clearedCookie(resp, weak.Name) {
		t.Fatal("challenging the shop rule cleared the collection pass")
	}

	strong := &http.Cookie{
		Name:  srv.authCookieName(collectionRule),
		Value: tokenWithStrength(t, srv, "fast", 1, collectionRule.Hash(), nil),
	}
	resp, body = getWithCookies(t, cli, ts.URL+"/shop/rings", strong)
	if resp.StatusCode != http.StatusOK || body != "upstream" {
		t.Fatalf("pass with sufficient strength was not reused, got status %d body %q", resp.StatusCode, body)
	}
}

func TestFindAuthorizingAuthCookieLogsRejection(t *testing.T) {
	srv, _ := ruleScopedServer(t)
	rule := ruleForPath(t, srv, "/shop/rings")

	sign := func(claims jwt.MapClaims) string {
		t.Helper()
		token, err := srv.signJWT(claims, time.Minute)
		if err != nil {
			t.Fatalf("can't sign JWT: %v", err)
		}
		return token
	}

	tests := []struct {
		name              string
		restrictionHeader string
		value             string
		wantReason        string
	}{
		{
			name:              "malformed token",
			restrictionHeader: "X-Real-IP",
			value:             "not-a-jwt",
			wantReason:        "parse_error",
		},
		{
			name:              "restriction mismatch",
			restrictionHeader: "X-Real-IP",
			value:             sign(jwt.MapClaims{"restriction": "other"}),
			wantReason:        "restriction_mismatch",
		},
		{
			name:       "rule mismatch",
			value:      sign(jwt.MapClaims{"method": "metarefresh", "solvedDifficulty": 0}),
			wantReason: "rule_mismatch",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			srv.opts.JWTRestrictionHeader = tt.restrictionHeader
			srv.logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

			req := httptest.NewRequest(http.MethodGet, "http://example.com/shop/rings", nil)
			req.Header.Set("X-Real-IP", "192.0.2.1")
			req.AddCookie(&http.Cookie{Name: srv.authCookieName(rule), Value: tt.value})

			if ckie, _ := srv.findAuthorizingAuthCookie(req, rule); ckie != nil {
				t.Fatal("rejected cookie was accepted")
			}

			out := buf.String()
			if !strings.Contains(out, "rejected auth cookie") || !strings.Contains(out, tt.wantReason) {
				t.Fatalf("debug log does not contain %q:\n%s", tt.wantReason, out)
			}
		})
	}
}
