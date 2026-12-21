package config

import (
	"errors"
	"fmt"
)

var (
	ErrInvalidPassChallengeConfig            = errors.New("config: invalid passChallenge configuration")
	ErrInvalidChallengeStatus                = errors.New("config.PassChallenge: invalid invalidChallengeStatus")
	ErrInvalidChallengeBindingMode           = errors.New("config.PassChallenge.Binding: invalid mode")
	ErrInvalidChallengeBindingAction         = errors.New("config.PassChallenge.Binding: invalid action")
	ErrInvalidChallengeBindingIPv4Prefix     = errors.New("config.PassChallenge.Binding: ipv4Prefix must be between 0 and 32")
	ErrInvalidChallengeBindingIPv6Prefix     = errors.New("config.PassChallenge.Binding: ipv6Prefix must be between 0 and 128")
	ErrInvalidChallengeBindingNoChecks       = errors.New("config.PassChallenge.Binding: at least one of checkUserAgent, checkIP, or checkASN must be enabled")
	ErrInvalidChallengeBindingConfig         = errors.New("config.PassChallenge.Binding: invalid binding configuration")
	ErrInvalidChallengeBindingEscalationMode = errors.New("config.PassChallenge.Binding: invalid escalationMode")
	ErrInvalidChallengeMismatchAction        = errors.New("config.PassChallenge.Mismatch: invalid action")
)

type InvalidChallengeStatus int

const (
	InvalidChallengeStatusDefault           InvalidChallengeStatus = 0
	InvalidChallengeStatusBadRequest        InvalidChallengeStatus = 400
	InvalidChallengeStatusInternalServerErr InvalidChallengeStatus = 500
	InvalidChallengeStatusRedirect          InvalidChallengeStatus = 302
)

func (s InvalidChallengeStatus) valid() bool {
	switch s {
	case InvalidChallengeStatusDefault,
		InvalidChallengeStatusBadRequest,
		InvalidChallengeStatusInternalServerErr,
		InvalidChallengeStatusRedirect:
		return true
	default:
		return false
	}
}

type ChallengeBindingMode string

const (
	ChallengeBindingModeOff     ChallengeBindingMode = "off"
	ChallengeBindingModeMonitor ChallengeBindingMode = "monitor"
	ChallengeBindingModeEnforce ChallengeBindingMode = "enforce"
)

type ChallengeBindingAction string

const (
	ChallengeBindingActionRechallenge ChallengeBindingAction = "rechallenge"
	ChallengeBindingActionDeny        ChallengeBindingAction = "deny"
)

type ChallengeBindingEscalationMode string

const (
	// ChallengeBindingEscalationModeDouble multiplies the difficulty by two
	// for every mismatch past the escalation threshold.
	ChallengeBindingEscalationModeDouble ChallengeBindingEscalationMode = "double"
	// ChallengeBindingEscalationModeIncrement adds one difficulty level for
	// every mismatch past the escalation threshold. This is the default.
	ChallengeBindingEscalationModeIncrement ChallengeBindingEscalationMode = "increment"
)

type PassChallengeConfig struct {
	InvalidChallengeStatus InvalidChallengeStatus   `json:"invalidChallengeStatus,omitempty" yaml:"invalidChallengeStatus,omitempty"`
	Binding                *ChallengeBindingConfig  `json:"binding,omitempty" yaml:"binding,omitempty"`
	Mismatch               *ChallengeMismatchConfig `json:"mismatch,omitempty" yaml:"mismatch,omitempty"`
	RuleScopedCookies      *bool                    `json:"ruleScopedCookies,omitempty" yaml:"ruleScopedCookies,omitempty"`
}

// ChallengeMismatchAction controls what happens when a submitted challenge no
// longer matches the policy rule that the request evaluates to.
type ChallengeMismatchAction string

const (
	// ChallengeMismatchActionDeny rejects the challenge with an error page.
	ChallengeMismatchActionDeny ChallengeMismatchAction = "deny"
	// ChallengeMismatchActionRechallenge sends the client through one fresh
	// challenge under the current rule before rejecting it.
	ChallengeMismatchActionRechallenge ChallengeMismatchAction = "rechallenge"
)

// ChallengeMismatchConfig controls how policy mismatches are handled.
type ChallengeMismatchConfig struct {
	Action ChallengeMismatchAction `json:"action,omitempty" yaml:"action,omitempty"`
	// AcceptIfNotHarder accepts a solved challenge when the current rule uses
	// the same method and extensions with a difficulty no higher than the one
	// the challenge was issued for.
	AcceptIfNotHarder *bool `json:"acceptIfNotHarder,omitempty" yaml:"acceptIfNotHarder,omitempty"`
}

type ChallengeBindingConfig struct {
	Mode           *ChallengeBindingMode   `json:"mode,omitempty" yaml:"mode,omitempty"`
	Action         *ChallengeBindingAction `json:"action,omitempty" yaml:"action,omitempty"`
	CheckUserAgent *bool                   `json:"checkUserAgent,omitempty" yaml:"checkUserAgent,omitempty"`
	CheckIP        *bool                   `json:"checkIP,omitempty" yaml:"checkIP,omitempty"`
	CheckASN       *bool                   `json:"checkASN,omitempty" yaml:"checkASN,omitempty"`
	IPv4Prefix     *int                    `json:"ipv4Prefix,omitempty" yaml:"ipv4Prefix,omitempty"`
	IPv6Prefix     *int                    `json:"ipv6Prefix,omitempty" yaml:"ipv6Prefix,omitempty"`
	// EscalateDifficulty doubles the difficulty of replacement challenges for
	// a client identity that keeps failing enforced binding checks. It only
	// takes effect with mode=enforce and action=rechallenge.
	EscalateDifficulty *bool `json:"escalateDifficulty,omitempty" yaml:"escalateDifficulty,omitempty"`
	// EscalationMode selects how much each mismatch past the threshold raises
	// the difficulty. The default (increment) adds one level, double
	// multiplies by two. Both cap at the policy maximum.
	EscalationMode *ChallengeBindingEscalationMode `json:"escalationMode,omitempty" yaml:"escalationMode,omitempty"`
}

func (c *PassChallengeConfig) Valid() error {
	if c == nil {
		return nil
	}

	var errs []error

	if !c.InvalidChallengeStatus.valid() {
		errs = append(errs, fmt.Errorf("%w: %d", ErrInvalidChallengeStatus, c.InvalidChallengeStatus))
	}

	if c.Binding != nil {
		if err := c.Binding.Valid(); err != nil {
			errs = append(errs, err)
		}
	}

	if c.Mismatch != nil {
		if err := c.Mismatch.Valid(); err != nil {
			errs = append(errs, err)
		}
	}

	if len(errs) != 0 {
		return errors.Join(ErrInvalidPassChallengeConfig, errors.Join(errs...))
	}

	return nil
}

func (c *ChallengeMismatchConfig) Valid() error {
	if c == nil {
		return nil
	}

	switch c.Action {
	case "", ChallengeMismatchActionDeny, ChallengeMismatchActionRechallenge:
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrInvalidChallengeMismatchAction, c.Action)
	}
}

func (c *ChallengeBindingConfig) Valid() error {
	if c == nil {
		return nil
	}

	var errs []error

	if c.Mode != nil && *c.Mode != "" {
		switch *c.Mode {
		case ChallengeBindingModeOff, ChallengeBindingModeMonitor, ChallengeBindingModeEnforce:
		default:
			errs = append(errs, fmt.Errorf("%w: %q", ErrInvalidChallengeBindingMode, *c.Mode))
		}
	}

	if c.Action != nil && *c.Action != "" {
		switch *c.Action {
		case ChallengeBindingActionRechallenge, ChallengeBindingActionDeny:
		default:
			errs = append(errs, fmt.Errorf("%w: %q", ErrInvalidChallengeBindingAction, *c.Action))
		}
	}

	if c.IPv4Prefix != nil && (*c.IPv4Prefix < 0 || *c.IPv4Prefix > 32) {
		errs = append(errs, fmt.Errorf("%w: %d", ErrInvalidChallengeBindingIPv4Prefix, *c.IPv4Prefix))
	}

	if c.IPv6Prefix != nil && (*c.IPv6Prefix < 0 || *c.IPv6Prefix > 128) {
		errs = append(errs, fmt.Errorf("%w: %d", ErrInvalidChallengeBindingIPv6Prefix, *c.IPv6Prefix))
	}

	if c.GetMode() != ChallengeBindingModeOff && !c.GetCheckUserAgent() && !c.GetCheckIP() && !c.GetCheckASN() {
		errs = append(errs, ErrInvalidChallengeBindingNoChecks)
	}

	if c.EscalationMode != nil && *c.EscalationMode != "" {
		switch *c.EscalationMode {
		case ChallengeBindingEscalationModeDouble, ChallengeBindingEscalationModeIncrement:
		default:
			errs = append(errs, fmt.Errorf("%w: %q", ErrInvalidChallengeBindingEscalationMode, *c.EscalationMode))
		}
	}

	if len(errs) != 0 {
		return errors.Join(ErrInvalidChallengeBindingConfig, errors.Join(errs...))
	}

	return nil
}

// GetInvalidChallengeStatus returns the configured status for unavailable
// challenges. The zero value preserves the upstream behavior (HTTP 500).
func (c *PassChallengeConfig) GetInvalidChallengeStatus() int {
	if c == nil || c.InvalidChallengeStatus == InvalidChallengeStatusDefault {
		return int(InvalidChallengeStatusInternalServerErr)
	}
	return int(c.InvalidChallengeStatus)
}

func (c *PassChallengeConfig) GetBinding() *ChallengeBindingConfig {
	if c == nil {
		return nil
	}
	return c.Binding
}

func (c *PassChallengeConfig) GetMismatch() *ChallengeMismatchConfig {
	if c == nil {
		return nil
	}
	return c.Mismatch
}

func (c *ChallengeMismatchConfig) GetAction() ChallengeMismatchAction {
	if c == nil || c.Action == "" {
		return ChallengeMismatchActionDeny
	}
	return c.Action
}

func (c *ChallengeMismatchConfig) GetAcceptIfNotHarder() bool {
	if c == nil || c.AcceptIfNotHarder == nil {
		return false
	}
	return *c.AcceptIfNotHarder
}

// GetRuleScopedCookies reports whether auth cookies are scoped per policy
// rule. The default (false) keeps the upstream single auth cookie.
func (c *PassChallengeConfig) GetRuleScopedCookies() bool {
	if c == nil || c.RuleScopedCookies == nil {
		return false
	}
	return *c.RuleScopedCookies
}

func (b *ChallengeBindingConfig) GetMode() ChallengeBindingMode {
	if b == nil || b.Mode == nil || *b.Mode == "" {
		return ChallengeBindingModeOff
	}
	return *b.Mode
}

func (b *ChallengeBindingConfig) GetAction() ChallengeBindingAction {
	if b == nil || b.Action == nil || *b.Action == "" {
		return ChallengeBindingActionRechallenge
	}
	return *b.Action
}

func (b *ChallengeBindingConfig) GetCheckUserAgent() bool {
	if b == nil || b.CheckUserAgent == nil {
		return true
	}
	return *b.CheckUserAgent
}

func (b *ChallengeBindingConfig) GetCheckIP() bool {
	if b == nil || b.CheckIP == nil {
		return true
	}
	return *b.CheckIP
}

// GetCheckASN reports whether the ASN recorded when the challenge was issued
// must match the ASN of the redemption request.
func (b *ChallengeBindingConfig) GetCheckASN() bool {
	if b == nil || b.CheckASN == nil {
		return false
	}
	return *b.CheckASN
}

// GetEscalateDifficulty reports whether enforced binding mismatches should
// raise the difficulty of replacement challenges. The default (false) keeps
// the base policy difficulty.
func (b *ChallengeBindingConfig) GetEscalateDifficulty() bool {
	if b == nil || b.EscalateDifficulty == nil {
		return false
	}
	return *b.EscalateDifficulty
}

// GetEscalationMode returns how each mismatch past the threshold raises the
// difficulty. The default (increment) adds one difficulty level.
func (b *ChallengeBindingConfig) GetEscalationMode() ChallengeBindingEscalationMode {
	if b == nil || b.EscalationMode == nil || *b.EscalationMode == "" {
		return ChallengeBindingEscalationModeIncrement
	}
	return *b.EscalationMode
}

func (b *ChallengeBindingConfig) GetIPv4Prefix() int {
	if b == nil || b.IPv4Prefix == nil {
		return 24
	}
	return *b.IPv4Prefix
}

func (b *ChallengeBindingConfig) GetIPv6Prefix() int {
	if b == nil || b.IPv6Prefix == nil {
		return 48
	}
	return *b.IPv6Prefix
}
