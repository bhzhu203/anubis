package config

import (
	"errors"
	"strings"
	"testing"
)

func TestChallengeRulesRandomModes(t *testing.T) {
	tests := []struct {
		name     string
		modes    []string
		wantErrs []error
	}{
		{name: "unset", modes: nil},
		{name: "empty list", modes: []string{}},
		{
			name: "all modes",
			modes: []string{
				"click",
				"grid",
				"grid-dynamic",
				"long-press",
				"slide",
				"slide-dynamic",
			},
		},
		{name: "subset", modes: []string{"click", "slide-dynamic"}},
		{name: "empty entry", modes: []string{""}, wantErrs: []error{ErrChallengeRandomModeEmpty}},
		{name: "unknown entry", modes: []string{"fast"}, wantErrs: []error{ErrChallengeRandomModeUnknown}},
		{name: "random entry rejected", modes: []string{"random"}, wantErrs: []error{ErrChallengeRandomModeUnknown}},
		{name: "repeated entry", modes: []string{"grid", "grid"}, wantErrs: []error{ErrChallengeRandomModeRepeat}},
		{
			name:     "multiple errors joined",
			modes:    []string{"", "fast", "grid", "grid"},
			wantErrs: []error{ErrChallengeRandomModeEmpty, ErrChallengeRandomModeUnknown, ErrChallengeRandomModeRepeat},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cr := ChallengeRules{Algorithm: "random", RandomModes: tt.modes}
			err := cr.Valid()
			if len(tt.wantErrs) == 0 {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected an error, got nil")
			}
			for _, wantErr := range tt.wantErrs {
				if !errors.Is(err, wantErr) {
					t.Errorf("wanted error %v, got: %v", wantErr, err)
				}
			}
		})
	}
}

func TestChallengeRulesRandomModesYAML(t *testing.T) {
	var cr ChallengeRules
	input := "algorithm: random\nrandom_modes:\n  - click\n  - grid-dynamic\n  - slide-dynamic\n"
	if err := decodeYAMLDocument(strings.NewReader(input), true, &cr); err != nil {
		t.Fatalf("decodeYAMLDocument() error = %v", err)
	}
	want := []string{"click", "grid-dynamic", "slide-dynamic"}
	if len(cr.RandomModes) != len(want) {
		t.Fatalf("wanted random_modes %v, got %v", want, cr.RandomModes)
	}
	for idx := range want {
		if cr.RandomModes[idx] != want[idx] {
			t.Fatalf("wanted random_modes %v, got %v", want, cr.RandomModes)
		}
	}
}
