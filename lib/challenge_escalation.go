package lib

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/TecharoHQ/anubis/internal"
	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/policy"
)

const (
	// bindingEscalationThreshold is the number of enforced binding mismatches
	// a client identity may accumulate in one window before its challenges get
	// harder. The first mismatch never escalates.
	bindingEscalationThreshold = 2
	// bindingEscalationMaxDifficulty caps escalated difficulty. The policy
	// maximum is 7, so the cap only takes effect after three escalations.
	bindingEscalationMaxDifficulty = 8
	bindingEscalationWindow        = 10 * time.Minute
)

// bindingEscalationEnabled reports whether an enforced mismatch should raise
// the difficulty of the replacement challenge. It requires the explicit
// escalateDifficulty opt-in and a rechallenge action: deny actions do not
// rechallenge, so escalating there would only penalize other clients sharing
// the identity.
func (s *Server) bindingEscalationEnabled() bool {
	binding := s.policy.PassChallenge.GetBinding()
	return binding != nil &&
		binding.GetEscalateDifficulty() &&
		binding.GetMode() == config.ChallengeBindingModeEnforce &&
		binding.GetAction() == config.ChallengeBindingActionRechallenge
}

// recordBindingViolation remembers one enforced mismatch for ua. The user
// agent identifies rotating clients because their address changes every
// request and cannot be used as a key.
func (s *Server) recordBindingViolation(ua string) {
	if s.escalations == nil || ua == "" {
		return
	}
	key := internal.SHA256sum(ua)
	count, _ := s.escalations.Get(key)
	s.escalations.Set(key, count+1, bindingEscalationWindow)
}

// escalatedDifficulty returns the difficulty to issue and the number of
// mismatches seen for ua in the current window. Each mismatch past the
// threshold raises the difficulty according to the configured escalation
// mode, stopping at bindingEscalationMaxDifficulty.
func (s *Server) escalatedDifficulty(ua string, base int) (int, int) {
	if s.escalations == nil || ua == "" || base <= 0 || base >= bindingEscalationMaxDifficulty {
		return base, 0
	}
	count, ok := s.escalations.Get(internal.SHA256sum(ua))
	if !ok || count < bindingEscalationThreshold {
		return base, count
	}

	steps := count - bindingEscalationThreshold + 1

	if s.policy.PassChallenge.GetBinding().GetEscalationMode() == config.ChallengeBindingEscalationModeIncrement {
		difficulty := base + steps
		if difficulty >= bindingEscalationMaxDifficulty {
			difficulty = bindingEscalationMaxDifficulty
		}
		return difficulty, count
	}

	difficulty := base
	for range steps {
		difficulty *= 2
		if difficulty >= bindingEscalationMaxDifficulty {
			return bindingEscalationMaxDifficulty, count
		}
	}
	return difficulty, count
}

// escalateChallengeRule applies the escalated difficulty to a copy of rule.
// Policy rules are shared between requests, so they must never be mutated.
func (s *Server) escalateChallengeRule(ctx context.Context, lg *slog.Logger, ua string, rule *policy.Bot) *policy.Bot {
	if rule == nil || rule.Challenge == nil || !s.bindingEscalationEnabled() {
		return rule
	}

	base := rule.Challenge.Difficulty
	difficulty, count := s.escalatedDifficulty(ua, base)
	if difficulty == base {
		return rule
	}

	lg.DebugContext(ctx, "challenge difficulty escalated after binding mismatches",
		"base_difficulty", base,
		"difficulty", difficulty,
		"violations", count,
		"mode", s.policy.PassChallenge.GetBinding().GetEscalationMode(),
	)

	copied := *rule
	copiedChallenge := *rule.Challenge
	copiedChallenge.Extensions = slices.Clone(rule.Challenge.Extensions)
	copiedChallenge.Difficulty = difficulty
	copied.Challenge = &copiedChallenge
	return &copied
}
