package config

import (
	"errors"
	"strings"
	"testing"
)

func countdownPtr(v int) *int {
	return &v
}

func TestChallengeRulesCountdownSeconds(t *testing.T) {
	tests := []struct {
		name    string
		value   *int
		wantErr error
	}{
		{name: "unset", value: nil},
		{name: "minimum", value: countdownPtr(1)},
		{name: "default", value: countdownPtr(10)},
		{name: "maximum", value: countdownPtr(60)},
		{name: "zero", value: countdownPtr(0), wantErr: ErrChallengeCountdownTooLow},
		{name: "negative", value: countdownPtr(-1), wantErr: ErrChallengeCountdownTooLow},
		{name: "too high", value: countdownPtr(61), wantErr: ErrChallengeCountdownTooHigh},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cr := ChallengeRules{Algorithm: "slide-dynamic", CountdownSeconds: tt.value}
			err := cr.Valid()
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("wanted %v, got: %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestChallengeRulesCountdownSecondsYAML(t *testing.T) {
	var cr ChallengeRules
	input := "algorithm: slide-dynamic\ncountdown_seconds: 12\n"
	if err := decodeYAMLDocument(strings.NewReader(input), true, &cr); err != nil {
		t.Fatalf("decodeYAMLDocument() error = %v", err)
	}
	if cr.CountdownSeconds == nil || *cr.CountdownSeconds != 12 {
		t.Fatalf("wanted countdown_seconds 12, got %v", cr.CountdownSeconds)
	}
}
