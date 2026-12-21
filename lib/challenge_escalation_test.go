package lib

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/TecharoHQ/anubis/decaymap"
	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/policy"
)

func escalationServer(t *testing.T, binding *config.ChallengeBindingConfig) *Server {
	t.Helper()

	m := decaymap.New[string, int]()
	t.Cleanup(m.Close)

	return &Server{
		policy: &policy.ParsedConfig{
			PassChallenge: &config.PassChallengeConfig{Binding: binding},
		},
		escalations: m,
	}
}

func TestEscalatedDifficulty(t *testing.T) {
	tests := []struct {
		name        string
		violations  int
		base        int
		mode        config.ChallengeBindingEscalationMode
		want        int
		wantCount   int
		otherAgent  bool
		enforceMode bool
	}{
		{name: "no violations", violations: 0, base: 2, want: 2, wantCount: 0},
		{name: "below threshold", violations: 1, base: 2, want: 2, wantCount: 1},
		{name: "double at threshold", violations: 2, base: 2, mode: config.ChallengeBindingEscalationModeDouble, want: 4, wantCount: 2},
		{name: "double twice", violations: 3, base: 1, mode: config.ChallengeBindingEscalationModeDouble, want: 4, wantCount: 3},
		{name: "double capped", violations: 4, base: 1, mode: config.ChallengeBindingEscalationModeDouble, want: 8, wantCount: 4},
		{name: "double cap holds", violations: 10, base: 2, mode: config.ChallengeBindingEscalationModeDouble, want: 8, wantCount: 10},
		{name: "zero base never escalates", violations: 5, base: 0, want: 0, wantCount: 0},
		{name: "base above cap is left alone", violations: 5, base: 9, want: 9, wantCount: 0},
		{name: "other user agent is unaffected", violations: 5, base: 2, want: 2, wantCount: 0, otherAgent: true},
		{
			name:       "increment is the default at threshold",
			violations: 2,
			base:       2,
			want:       3,
			wantCount:  2,
		},
		{
			name:       "increment is the default twice",
			violations: 3,
			base:       1,
			want:       3,
			wantCount:  3,
		},
		{
			name:       "increment is the default and capped",
			violations: 10,
			base:       2,
			want:       8,
			wantCount:  10,
		},
		{
			name:       "increment zero base never escalates",
			violations: 5,
			base:       0,
			mode:       config.ChallengeBindingEscalationModeIncrement,
			want:       0,
			wantCount:  0,
		},
		{
			name:       "increment base above cap is left alone",
			violations: 5,
			base:       9,
			mode:       config.ChallengeBindingEscalationModeIncrement,
			want:       9,
			wantCount:  0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			binding := &config.ChallengeBindingConfig{
				Mode:               bindingMode(config.ChallengeBindingModeEnforce),
				Action:             bindingAction(config.ChallengeBindingActionRechallenge),
				EscalateDifficulty: bindingBool(true),
			}
			if tt.mode != "" {
				binding.EscalationMode = &tt.mode
			}
			srv := escalationServer(t, binding)

			for range tt.violations {
				srv.recordBindingViolation("test-agent")
			}

			ua := "test-agent"
			if tt.otherAgent {
				ua = "other-agent"
			}

			got, count := srv.escalatedDifficulty(ua, tt.base)
			if got != tt.want {
				t.Errorf("difficulty = %d, wanted %d", got, tt.want)
			}
			if count != tt.wantCount {
				t.Errorf("count = %d, wanted %d", count, tt.wantCount)
			}
		})
	}
}

func TestBindingEscalationEnabled(t *testing.T) {
	tests := []struct {
		name    string
		binding *config.ChallengeBindingConfig
		want    bool
	}{
		{name: "no binding", want: false},
		{name: "off", binding: &config.ChallengeBindingConfig{Mode: bindingMode(config.ChallengeBindingModeOff)}, want: false},
		{name: "monitor", binding: &config.ChallengeBindingConfig{Mode: bindingMode(config.ChallengeBindingModeMonitor)}, want: false},
		{
			name: "enforce deny",
			binding: &config.ChallengeBindingConfig{
				Mode:               bindingMode(config.ChallengeBindingModeEnforce),
				Action:             bindingAction(config.ChallengeBindingActionDeny),
				EscalateDifficulty: bindingBool(true),
			},
			want: false,
		},
		{
			name: "enforce default action without switch",
			binding: &config.ChallengeBindingConfig{
				Mode: bindingMode(config.ChallengeBindingModeEnforce),
			},
			want: false,
		},
		{
			name: "enforce rechallenge without switch",
			binding: &config.ChallengeBindingConfig{
				Mode:   bindingMode(config.ChallengeBindingModeEnforce),
				Action: bindingAction(config.ChallengeBindingActionRechallenge),
			},
			want: false,
		},
		{
			name: "switch on while monitor",
			binding: &config.ChallengeBindingConfig{
				Mode:               bindingMode(config.ChallengeBindingModeMonitor),
				EscalateDifficulty: bindingBool(true),
			},
			want: false,
		},
		{
			name: "switch on while deny",
			binding: &config.ChallengeBindingConfig{
				Mode:               bindingMode(config.ChallengeBindingModeEnforce),
				Action:             bindingAction(config.ChallengeBindingActionDeny),
				EscalateDifficulty: bindingBool(true),
			},
			want: false,
		},
		{
			name: "enforce default action with switch",
			binding: &config.ChallengeBindingConfig{
				Mode:               bindingMode(config.ChallengeBindingModeEnforce),
				EscalateDifficulty: bindingBool(true),
			},
			want: true,
		},
		{
			name: "enforce rechallenge with switch",
			binding: &config.ChallengeBindingConfig{
				Mode:               bindingMode(config.ChallengeBindingModeEnforce),
				Action:             bindingAction(config.ChallengeBindingActionRechallenge),
				EscalateDifficulty: bindingBool(true),
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := escalationServer(t, tt.binding)
			if got := srv.bindingEscalationEnabled(); got != tt.want {
				t.Errorf("bindingEscalationEnabled = %v, wanted %v", got, tt.want)
			}
		})
	}
}

func TestEscalateChallengeRuleDoesNotMutatePolicy(t *testing.T) {
	srv := escalationServer(t, &config.ChallengeBindingConfig{
		Mode:               bindingMode(config.ChallengeBindingModeEnforce),
		EscalateDifficulty: bindingBool(true),
	})
	for range 2 {
		srv.recordBindingViolation("test-agent")
	}

	rule := &policy.Bot{
		Name: "test",
		Challenge: &config.ChallengeRules{
			Algorithm:  "fast",
			Difficulty: 1,
			Extensions: []string{"metadata"},
		},
	}

	lg := slog.New(slog.NewJSONHandler(io.Discard, nil))
	escalated := srv.escalateChallengeRule(context.Background(), lg, "test-agent", rule)

	if escalated.Challenge.Difficulty != 2 {
		t.Fatalf("escalated difficulty = %d, wanted 2", escalated.Challenge.Difficulty)
	}
	if rule.Challenge.Difficulty != 1 {
		t.Fatalf("policy rule was mutated: difficulty = %d", rule.Challenge.Difficulty)
	}
	if len(escalated.Challenge.Extensions) != 1 || escalated.Challenge.Extensions[0] != "metadata" {
		t.Fatalf("extensions lost: %#v", escalated.Challenge.Extensions)
	}
}

func TestChallengeIssueEscalatesAfterBindingViolations(t *testing.T) {
	tests := []struct {
		name       string
		mode       config.ChallengeBindingEscalationMode
		violations int
		want       int
	}{
		{name: "double", mode: config.ChallengeBindingEscalationModeDouble, violations: 2, want: 2},
		{name: "increment default", violations: 3, want: 3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := spawnAnubis(t, Options{
				Next:   http.NewServeMux(),
				Policy: loadPolicies(t, "testdata/test_config.yaml", 0),
			})
			binding := &config.ChallengeBindingConfig{
				Mode:               bindingMode(config.ChallengeBindingModeEnforce),
				EscalateDifficulty: bindingBool(true),
			}
			if tt.mode != "" {
				binding.EscalationMode = &tt.mode
			}
			srv.policy.PassChallenge = &config.PassChallengeConfig{Binding: binding}
			ts := httptest.NewServer(srv)
			t.Cleanup(ts.Close)

			const ua = "escalation-test-agent"
			for range tt.violations {
				srv.recordBindingViolation(ua)
			}

			chall := makeChallengeForAgent(t, ts, ua)
			if got := storedChallenge(t, srv, chall.ID).Difficulty; got != tt.want {
				t.Fatalf("escalated challenge difficulty = %d, wanted %d", got, tt.want)
			}

			fresh := makeChallengeForAgent(t, ts, "another-agent")
			if got := storedChallenge(t, srv, fresh.ID).Difficulty; got != 1 {
				t.Fatalf("unrelated challenge difficulty = %d, wanted 1", got)
			}
		})
	}
}

func makeChallengeForAgent(t *testing.T, ts *httptest.Server, ua string) challengeResp {
	t.Helper()

	req, err := http.NewRequest(http.MethodPost, ts.URL+"/.within.website/x/cmd/anubis/api/make-challenge?redir=%2F", nil)
	if err != nil {
		t.Fatalf("can't make challenge request: %v", err)
	}
	req.Header.Set("X-Real-IP", "192.0.2.1")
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
