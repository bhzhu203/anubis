package config

import (
	"errors"
	"testing"
)

func ptr[T any](v T) *T {
	return &v
}

func TestPassChallengeConfigValid(t *testing.T) {
	tests := []struct {
		name string
		cfg  *PassChallengeConfig
		err  error
	}{
		{name: "nil"},
		{name: "defaults", cfg: &PassChallengeConfig{}},
		{name: "status 400", cfg: &PassChallengeConfig{InvalidChallengeStatus: 400}},
		{name: "status 500", cfg: &PassChallengeConfig{InvalidChallengeStatus: 500}},
		{name: "status 302", cfg: &PassChallengeConfig{InvalidChallengeStatus: 302}},
		{name: "invalid status", cfg: &PassChallengeConfig{InvalidChallengeStatus: 418}, err: ErrInvalidChallengeStatus},
		{
			name: "binding monitor",
			cfg: &PassChallengeConfig{Binding: &ChallengeBindingConfig{
				Mode: ptr(ChallengeBindingModeMonitor),
			}},
		},
		{
			name: "invalid binding mode",
			cfg: &PassChallengeConfig{Binding: &ChallengeBindingConfig{
				Mode: ptr(ChallengeBindingMode("wat")),
			}},
			err: ErrInvalidChallengeBindingMode,
		},
		{
			name: "invalid binding action",
			cfg: &PassChallengeConfig{Binding: &ChallengeBindingConfig{
				Mode:   ptr(ChallengeBindingModeEnforce),
				Action: ptr(ChallengeBindingAction("wat")),
			}},
			err: ErrInvalidChallengeBindingAction,
		},
		{
			name: "invalid ipv4 prefix",
			cfg: &PassChallengeConfig{Binding: &ChallengeBindingConfig{
				IPv4Prefix: ptr(33),
			}},
			err: ErrInvalidChallengeBindingIPv4Prefix,
		},
		{
			name: "invalid ipv6 prefix",
			cfg: &PassChallengeConfig{Binding: &ChallengeBindingConfig{
				IPv6Prefix: ptr(129),
			}},
			err: ErrInvalidChallengeBindingIPv6Prefix,
		},
		{
			name: "no checks while enforcing",
			cfg: &PassChallengeConfig{Binding: &ChallengeBindingConfig{
				Mode:           ptr(ChallengeBindingModeEnforce),
				CheckUserAgent: ptr(false),
				CheckIP:        ptr(false),
				CheckASN:       ptr(false),
			}},
			err: ErrInvalidChallengeBindingNoChecks,
		},
		{
			name: "only asn check while enforcing",
			cfg: &PassChallengeConfig{Binding: &ChallengeBindingConfig{
				Mode:           ptr(ChallengeBindingModeEnforce),
				CheckUserAgent: ptr(false),
				CheckIP:        ptr(false),
				CheckASN:       ptr(true),
			}},
		},
		{
			name: "no checks while off is allowed",
			cfg: &PassChallengeConfig{Binding: &ChallengeBindingConfig{
				Mode:           ptr(ChallengeBindingModeOff),
				CheckUserAgent: ptr(false),
				CheckIP:        ptr(false),
			}},
		},
		{
			name: "one check while enforcing",
			cfg: &PassChallengeConfig{Binding: &ChallengeBindingConfig{
				Mode:           ptr(ChallengeBindingModeEnforce),
				CheckUserAgent: ptr(false),
			}},
		},
		{
			name: "mismatch default",
			cfg:  &PassChallengeConfig{Mismatch: &ChallengeMismatchConfig{}},
		},
		{
			name: "mismatch deny",
			cfg: &PassChallengeConfig{Mismatch: &ChallengeMismatchConfig{
				Action: ChallengeMismatchActionDeny,
			}},
		},
		{
			name: "mismatch rechallenge",
			cfg: &PassChallengeConfig{Mismatch: &ChallengeMismatchConfig{
				Action: ChallengeMismatchActionRechallenge,
			}},
		},
		{
			name: "mismatch accept if not harder",
			cfg: &PassChallengeConfig{Mismatch: &ChallengeMismatchConfig{
				AcceptIfNotHarder: ptr(true),
			}},
		},
		{
			name: "invalid mismatch action",
			cfg: &PassChallengeConfig{Mismatch: &ChallengeMismatchConfig{
				Action: ChallengeMismatchAction("wat"),
			}},
			err: ErrInvalidChallengeMismatchAction,
		},
		{
			name: "double escalation mode",
			cfg: &PassChallengeConfig{Binding: &ChallengeBindingConfig{
				EscalationMode: ptr(ChallengeBindingEscalationModeDouble),
			}},
		},
		{
			name: "increment escalation mode",
			cfg: &PassChallengeConfig{Binding: &ChallengeBindingConfig{
				EscalationMode: ptr(ChallengeBindingEscalationModeIncrement),
			}},
		},
		{
			name: "invalid escalation mode",
			cfg: &PassChallengeConfig{Binding: &ChallengeBindingConfig{
				EscalationMode: ptr(ChallengeBindingEscalationMode("wat")),
			}},
			err: ErrInvalidChallengeBindingEscalationMode,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.cfg.Valid(); !errors.Is(err, tt.err) {
				t.Fatalf("wanted %v, got %v", tt.err, err)
			}
		})
	}
}

func TestPassChallengeConfigDefaults(t *testing.T) {
	var cfg *PassChallengeConfig

	if got := cfg.GetInvalidChallengeStatus(); got != 500 {
		t.Fatalf("nil status: wanted 500, got %d", got)
	}
	if got := cfg.GetBinding(); got != nil {
		t.Fatalf("nil binding: wanted nil, got %#v", got)
	}
	if cfg.GetRuleScopedCookies() {
		t.Fatal("nil config: rule scoped cookies should default to false")
	}
	if got := cfg.GetMismatch(); got != nil {
		t.Fatalf("nil mismatch: wanted nil, got %#v", got)
	}

	var mismatch *ChallengeMismatchConfig
	if got := mismatch.GetAction(); got != ChallengeMismatchActionDeny {
		t.Fatalf("wanted deny, got %q", got)
	}
	if mismatch.GetAcceptIfNotHarder() {
		t.Fatal("nil mismatch: acceptIfNotHarder should default to false")
	}
	mismatch = &ChallengeMismatchConfig{Action: ChallengeMismatchActionRechallenge}
	if got := mismatch.GetAction(); got != ChallengeMismatchActionRechallenge {
		t.Fatalf("wanted rechallenge, got %q", got)
	}
	if mismatch.GetAcceptIfNotHarder() {
		t.Fatal("unset acceptIfNotHarder should default to false")
	}
	mismatch.AcceptIfNotHarder = ptr(true)
	if !mismatch.GetAcceptIfNotHarder() {
		t.Fatal("wanted acceptIfNotHarder true")
	}

	cfg = &PassChallengeConfig{InvalidChallengeStatus: 302}
	if got := cfg.GetInvalidChallengeStatus(); got != 302 {
		t.Fatalf("wanted 302, got %d", got)
	}
	if cfg.GetRuleScopedCookies() {
		t.Fatal("unset ruleScopedCookies should default to false")
	}

	cfg = &PassChallengeConfig{RuleScopedCookies: ptr(true)}
	if !cfg.GetRuleScopedCookies() {
		t.Fatal("wanted rule scoped cookies enabled")
	}

	var binding *ChallengeBindingConfig
	if got := binding.GetMode(); got != ChallengeBindingModeOff {
		t.Fatalf("wanted off, got %q", got)
	}
	if got := binding.GetAction(); got != ChallengeBindingActionRechallenge {
		t.Fatalf("wanted rechallenge, got %q", got)
	}
	if !binding.GetCheckUserAgent() || !binding.GetCheckIP() {
		t.Fatal("checks should default to true")
	}
	if binding.GetCheckASN() {
		t.Fatal("asn check should default to false")
	}
	if got := binding.GetIPv4Prefix(); got != 24 {
		t.Fatalf("wanted 24, got %d", got)
	}
	if got := binding.GetIPv6Prefix(); got != 48 {
		t.Fatalf("wanted 48, got %d", got)
	}
	if binding.GetEscalateDifficulty() {
		t.Fatal("escalateDifficulty should default to false")
	}
	if got := binding.GetEscalationMode(); got != ChallengeBindingEscalationModeIncrement {
		t.Fatalf("wanted increment, got %q", got)
	}

	binding = &ChallengeBindingConfig{
		Mode:               ptr(ChallengeBindingModeEnforce),
		Action:             ptr(ChallengeBindingActionDeny),
		CheckUserAgent:     ptr(false),
		CheckIP:            ptr(true),
		CheckASN:           ptr(true),
		IPv4Prefix:         ptr(32),
		IPv6Prefix:         ptr(128),
		EscalateDifficulty: ptr(true),
		EscalationMode:     ptr(ChallengeBindingEscalationModeIncrement),
	}
	if got := binding.GetMode(); got != ChallengeBindingModeEnforce {
		t.Fatalf("wanted enforce, got %q", got)
	}
	if got := binding.GetAction(); got != ChallengeBindingActionDeny {
		t.Fatalf("wanted deny, got %q", got)
	}
	if binding.GetCheckUserAgent() || !binding.GetCheckIP() {
		t.Fatal("unexpected check defaults")
	}
	if !binding.GetCheckASN() {
		t.Fatal("wanted asn check enabled")
	}
	if got := binding.GetIPv4Prefix(); got != 32 {
		t.Fatalf("wanted 32, got %d", got)
	}
	if got := binding.GetIPv6Prefix(); got != 128 {
		t.Fatalf("wanted 128, got %d", got)
	}
	if !binding.GetEscalateDifficulty() {
		t.Fatal("wanted escalateDifficulty enabled")
	}
	if got := binding.GetEscalationMode(); got != ChallengeBindingEscalationModeIncrement {
		t.Fatalf("wanted increment, got %q", got)
	}
}
