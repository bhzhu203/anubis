package config

import (
	"errors"
	"testing"
	"time"
)

func TestChallengeRulesCookieExpiration(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		wantErr bool
	}{
		{name: "unset", value: ""},
		{name: "minutes", value: "90m"},
		{name: "hours", value: "24h"},
		{name: "zero", value: "0s", wantErr: true},
		{name: "negative", value: "-1h", wantErr: true},
		{name: "garbage", value: "soon", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cr := ChallengeRules{Algorithm: "fast", CookieExpiration: tt.value}
			err := cr.Valid()

			if tt.wantErr {
				if !errors.Is(err, ErrChallengeCookieExpiration) {
					t.Fatalf("wanted ErrChallengeCookieExpiration, got: %v", err)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestChallengeRulesGetCookieExpiration(t *testing.T) {
	def := 7 * 24 * time.Hour

	tests := []struct {
		name string
		cr   *ChallengeRules
		want time.Duration
	}{
		{name: "nil rules", cr: nil, want: def},
		{name: "unset", cr: &ChallengeRules{}, want: def},
		{name: "invalid falls back", cr: &ChallengeRules{CookieExpiration: "soon"}, want: def},
		{name: "override", cr: &ChallengeRules{CookieExpiration: "90s"}, want: 90 * time.Second},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cr.GetCookieExpiration(def); got != tt.want {
				t.Fatalf("wanted %s, got %s", tt.want, got)
			}
		})
	}
}
