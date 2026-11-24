package lib

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/internal"
	"github.com/TecharoHQ/anubis/lib/challenge"
	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/store"
)

func issueChallengeRaw(t *testing.T, ts *httptest.Server, ip, ua string) challengeResp {
	t.Helper()

	req, err := http.NewRequest(http.MethodPost, ts.URL+"/.within.website/x/cmd/anubis/api/make-challenge?redir=%2F", nil)
	if err != nil {
		t.Fatalf("can't make challenge request: %v", err)
	}
	req.Header.Set("X-Real-IP", ip)
	req.Header.Set("User-Agent", ua)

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

func submitChallengeRaw(t *testing.T, srv *Server, chall challengeResp, ip, ua string) *httptest.ResponseRecorder {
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

	rec := httptest.NewRecorder()
	srv.PassChallenge(rec, req)
	return rec
}

func setStoredChallenge(t *testing.T, srv *Server, id string, mutate func(*challenge.Challenge)) {
	t.Helper()

	j := store.JSON[challenge.Challenge]{Underlying: srv.store}
	chall, err := j.Get(context.Background(), "challenge:"+id)
	if err != nil {
		t.Fatalf("can't read stored challenge: %v", err)
	}
	mutate(&chall)
	if err := j.Set(context.Background(), "challenge:"+id, chall, 30*time.Minute); err != nil {
		t.Fatalf("can't update stored challenge: %v", err)
	}
}

type challengeGetErrorStore struct{ store.Interface }

func (s challengeGetErrorStore) Get(ctx context.Context, key string) ([]byte, error) {
	if strings.HasPrefix(key, "challenge:") {
		return nil, errors.New("synthetic store failure")
	}
	return s.Interface.Get(ctx, key)
}

func TestChallengeUnavailableStatusNotFound(t *testing.T) {
	tests := []struct {
		name   string
		status config.InvalidChallengeStatus
		want   int
	}{
		{name: "default is 500", status: 0, want: http.StatusInternalServerError},
		{name: "explicit 500", status: config.InvalidChallengeStatusInternalServerErr, want: http.StatusInternalServerError},
		{name: "400", status: config.InvalidChallengeStatusBadRequest, want: http.StatusBadRequest},
		{name: "302", status: config.InvalidChallengeStatusRedirect, want: http.StatusFound},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := spawnAnubis(t, Options{Next: http.NewServeMux(), Policy: loadPolicies(t, "testdata/zero_difficulty.yaml", 0)})
			if tt.status != 0 {
				srv.policy.PassChallenge = &config.PassChallengeConfig{InvalidChallengeStatus: tt.status}
			}
			ts := httptest.NewServer(srv)
			t.Cleanup(ts.Close)

			chall := issueChallengeRaw(t, ts, "192.0.2.1", "Mozilla/5.0")
			if err := srv.store.Delete(context.Background(), "challenge:"+chall.ID); err != nil {
				t.Fatalf("can't delete challenge: %v", err)
			}

			rec := submitChallengeRaw(t, srv, chall, "192.0.2.1", "Mozilla/5.0")
			if rec.Code != tt.want {
				t.Fatalf("wanted %d, got %d", tt.want, rec.Code)
			}
			if authCookie(srv, rec.Result()) != nil {
				t.Fatal("unavailable challenge minted an auth cookie")
			}
			if tt.want == http.StatusFound {
				want := "/.within.website/?redir=" + url.QueryEscape("/")
				if got := rec.Header().Get("Location"); got != want {
					t.Fatalf("wanted redirect to %q, got %q", want, got)
				}
			}
		})
	}
}

func TestChallengeUnavailableStatusDoubleSpend(t *testing.T) {
	tests := []struct {
		name   string
		status config.InvalidChallengeStatus
		want   int
	}{
		{name: "default is 500", status: 0, want: http.StatusInternalServerError},
		{name: "400", status: config.InvalidChallengeStatusBadRequest, want: http.StatusBadRequest},
		{name: "302", status: config.InvalidChallengeStatusRedirect, want: http.StatusFound},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := spawnAnubis(t, Options{Next: http.NewServeMux(), Policy: loadPolicies(t, "testdata/zero_difficulty.yaml", 0)})
			if tt.status != 0 {
				srv.policy.PassChallenge = &config.PassChallengeConfig{InvalidChallengeStatus: tt.status}
			}
			ts := httptest.NewServer(srv)
			t.Cleanup(ts.Close)

			chall := issueChallengeRaw(t, ts, "192.0.2.1", "Mozilla/5.0")
			setStoredChallenge(t, srv, chall.ID, func(c *challenge.Challenge) { c.Spent = true })

			rec := submitChallengeRaw(t, srv, chall, "192.0.2.1", "Mozilla/5.0")
			if rec.Code != tt.want {
				t.Fatalf("wanted %d, got %d", tt.want, rec.Code)
			}
			if authCookie(srv, rec.Result()) != nil {
				t.Fatal("spent challenge minted an auth cookie")
			}
		})
	}
}

func TestChallengeStoreErrorStays500(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status config.InvalidChallengeStatus
	}{
		{name: "400", status: config.InvalidChallengeStatusBadRequest},
		{name: "302", status: config.InvalidChallengeStatusRedirect},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := spawnAnubis(t, Options{Next: http.NewServeMux(), Policy: loadPolicies(t, "testdata/zero_difficulty.yaml", 0)})
			srv.policy.PassChallenge = &config.PassChallengeConfig{InvalidChallengeStatus: tt.status}
			ts := httptest.NewServer(srv)
			t.Cleanup(ts.Close)

			chall := issueChallengeRaw(t, ts, "192.0.2.1", "Mozilla/5.0")
			srv.store = challengeGetErrorStore{srv.store}

			rec := submitChallengeRaw(t, srv, chall, "192.0.2.1", "Mozilla/5.0")
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("wanted 500 for a real store error, got %d", rec.Code)
			}
			if authCookie(srv, rec.Result()) != nil {
				t.Fatal("store error minted an auth cookie")
			}
		})
	}
}
