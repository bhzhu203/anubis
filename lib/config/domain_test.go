package config

import (
	"errors"
	"testing"
)

func TestDomainRulesValid(t *testing.T) {
	tests := []struct {
		name    string
		rules   *DomainRules
		wantErr error
	}{
		{
			name:  "include exact",
			rules: &DomainRules{Include: []string{"example.com", "shop.example.com"}},
		},
		{
			name:  "include wildcard",
			rules: &DomainRules{Include: []string{"*.example.com"}},
		},
		{
			name:  "exclude exact",
			rules: &DomainRules{Exclude: []string{"api.example.com"}},
		},
		{
			name:  "uppercase and trailing dot are accepted",
			rules: &DomainRules{Include: []string{"Example.COM."}},
		},
		{
			name:  "single label host",
			rules: &DomainRules{Include: []string{"localhost"}},
		},
		{
			name:    "include and exclude are mutually exclusive",
			rules:   &DomainRules{Include: []string{"example.com"}, Exclude: []string{"api.example.com"}},
			wantErr: ErrBotDomainsIncludeAndExclude,
		},
		{
			name:    "empty rules",
			rules:   &DomainRules{},
			wantErr: ErrBotDomainsEmpty,
		},
		{
			name:    "empty pattern",
			rules:   &DomainRules{Include: []string{"  "}},
			wantErr: ErrInvalidDomainPattern,
		},
		{
			name:    "scheme is rejected",
			rules:   &DomainRules{Include: []string{"https://example.com"}},
			wantErr: ErrInvalidDomainPattern,
		},
		{
			name:    "port is rejected",
			rules:   &DomainRules{Include: []string{"example.com:8443"}},
			wantErr: ErrInvalidDomainPattern,
		},
		{
			name:    "bare wildcard is rejected",
			rules:   &DomainRules{Include: []string{"*"}},
			wantErr: ErrInvalidDomainPattern,
		},
		{
			name:    "wildcard must be the first label",
			rules:   &DomainRules{Include: []string{"shop.*.example.com"}},
			wantErr: ErrInvalidDomainPattern,
		},
		{
			name:    "empty label is rejected",
			rules:   &DomainRules{Include: []string{"example..com"}},
			wantErr: ErrInvalidDomainPattern,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.rules.Valid()
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("Valid() = %v, wanted nil", err)
				}
				return
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Valid() = %v, wanted %v", err, tt.wantErr)
			}
		})
	}
}

func TestBotConfigValidWithOnlyDomains(t *testing.T) {
	cfg := &BotConfig{
		Name:    "domain-only",
		Action:  RuleAllow,
		Domains: &DomainRules{Include: []string{"example.com"}},
	}

	if err := cfg.Valid(); err != nil {
		t.Fatalf("Valid() = %v, wanted nil", err)
	}
}

func TestBotConfigZeroIncludesDomains(t *testing.T) {
	cfg := BotConfig{Domains: &DomainRules{Include: []string{"example.com"}}}
	if cfg.Zero() {
		t.Fatal("Zero() reported a rule with domains as empty")
	}
}
