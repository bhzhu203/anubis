package lib

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/internal"
	"github.com/golang-jwt/jwt/v5"
)

func TestPassChallengeRuleCookieExpiration(t *testing.T) {
	tests := []struct {
		name    string
		fixture string
		global  time.Duration
		want    time.Duration
	}{
		{
			name:    "rule overrides global",
			fixture: "testdata/rule_cookie_expiration.yaml",
			global:  10 * time.Minute,
			want:    90 * time.Second,
		},
		{
			name:    "rule inherits global",
			fixture: "testdata/rule_cookie_expiration_default.yaml",
			global:  10 * time.Minute,
			want:    10 * time.Minute,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := spawnAnubis(t, Options{
				Next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusNoContent)
				}),
				Policy:           loadPolicies(t, tt.fixture, 0),
				CookieExpiration: tt.global,
			})

			ts := httptest.NewServer(internal.RemoteXRealIP(true, "tcp", srv))
			defer ts.Close()

			cli := &http.Client{
				CheckRedirect: func(req *http.Request, via []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}

			req, err := http.NewRequest(http.MethodPost, ts.URL+"/.within.website/x/cmd/anubis/api/make-challenge", nil)
			if err != nil {
				t.Fatalf("can't make request: %v", err)
			}
			req.Header.Set("User-Agent", "Mozilla/5.0")
			q := req.URL.Query()
			q.Set("redir", "/")
			req.URL.RawQuery = q.Encode()

			resp, err := cli.Do(req)
			if err != nil {
				t.Fatalf("can't request challenge: %v", err)
			}
			defer resp.Body.Close() //nolint:errcheck

			var chall challengeResp
			if err := json.NewDecoder(resp.Body).Decode(&chall); err != nil {
				t.Fatalf("can't decode challenge: %v", err)
			}

			var testCookie *http.Cookie
			for _, c := range resp.Cookies() {
				if c.Name == srv.cookieName(anubis.TestCookieName) {
					testCookie = c
				}
			}
			if testCookie == nil {
				t.Fatal("make-challenge did not set the verification cookie")
			}

			nonce := 0
			calculated := internal.SHA256sum(fmt.Sprintf("%s%d", chall.Challenge, nonce))

			passReq, err := http.NewRequest(http.MethodGet, ts.URL+"/.within.website/x/cmd/anubis/api/pass-challenge", nil)
			if err != nil {
				t.Fatalf("can't make request: %v", err)
			}
			passReq.Header.Set("User-Agent", "Mozilla/5.0")
			passReq.AddCookie(testCookie)
			pq := passReq.URL.Query()
			pq.Set("response", calculated)
			pq.Set("nonce", fmt.Sprint(nonce))
			pq.Set("redir", "/")
			pq.Set("elapsedTime", "420")
			pq.Set("id", chall.ID)
			passReq.URL.RawQuery = pq.Encode()

			passResp, err := cli.Do(passReq)
			if err != nil {
				t.Fatalf("can't pass challenge: %v", err)
			}
			defer passResp.Body.Close() //nolint:errcheck

			if passResp.StatusCode != http.StatusFound {
				t.Fatalf("wanted %d from pass-challenge, got %d", http.StatusFound, passResp.StatusCode)
			}

			auth := authCookie(srv, passResp)
			if auth == nil {
				t.Fatal("pass-challenge did not set the auth cookie")
			}

			if remaining := time.Until(auth.Expires); remaining < tt.want-5*time.Second || remaining > tt.want+5*time.Second {
				t.Errorf("cookie expires in %s, wanted about %s", remaining, tt.want)
			}

			claims := jwt.MapClaims{}
			if _, _, err := jwt.NewParser().ParseUnverified(auth.Value, claims); err != nil {
				t.Fatalf("can't parse auth JWT: %v", err)
			}

			exp, expOK := claims["exp"].(float64)
			iat, iatOK := claims["iat"].(float64)
			if !expOK || !iatOK {
				t.Fatalf("JWT is missing exp/iat claims: %v", claims)
			}

			if lifetime := time.Duration(exp-iat) * time.Second; lifetime < tt.want-2*time.Second || lifetime > tt.want+2*time.Second {
				t.Errorf("JWT lifetime is %s, wanted about %s", lifetime, tt.want)
			}
		})
	}
}
