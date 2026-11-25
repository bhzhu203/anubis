package config

import (
	"errors"
	"testing"
)

func TestMascotValid(t *testing.T) {
	tests := []struct {
		name    string
		mascot  *Mascot
		wantErr bool
	}{
		{name: "nil mascot", mascot: nil},
		{name: "empty hosts", mascot: &Mascot{}},
		{name: "exact host", mascot: &Mascot{Hosts: map[string]string{"yfn-us.example.com": "ring"}}},
		{name: "glob host", mascot: &Mascot{Hosts: map[string]string{"*.example.com": "ring"}}},
		{name: "empty host", mascot: &Mascot{Hosts: map[string]string{"": "ring"}}, wantErr: true},
		{name: "host with port", mascot: &Mascot{Hosts: map[string]string{"example.com:8443": "ring"}}, wantErr: true},
		{name: "host with scheme", mascot: &Mascot{Hosts: map[string]string{"https://example.com": "ring"}}, wantErr: true},
		{name: "empty variant", mascot: &Mascot{Hosts: map[string]string{"example.com": ""}}, wantErr: true},
		{name: "variant with slash", mascot: &Mascot{Hosts: map[string]string{"example.com": "a/ring"}}, wantErr: true},
		{name: "variant with backslash", mascot: &Mascot{Hosts: map[string]string{"example.com": `a\ring`}}, wantErr: true},
		{name: "variant dot", mascot: &Mascot{Hosts: map[string]string{"example.com": "."}}, wantErr: true},
		{name: "variant dotdot", mascot: &Mascot{Hosts: map[string]string{"example.com": ".."}}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.mascot.Valid()
			if (err != nil) != tt.wantErr {
				t.Fatalf("Valid() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && !errors.Is(err, ErrInvalidMascot) {
				t.Fatalf("Valid() error = %v, want %v", err, ErrInvalidMascot)
			}
		})
	}
}

func TestMascotVariantFor(t *testing.T) {
	mascot := &Mascot{Hosts: map[string]string{
		"yfn-us.example.com": "ring",
		"*.alt.example":      "ring",
		"other.example.com":  "ring",
	}}

	tests := []struct {
		name string
		host string
		want string
	}{
		{name: "exact", host: "yfn-us.example.com", want: "ring"},
		{name: "case insensitive", host: "YFN-US.Example.COM", want: "ring"},
		{name: "host with port", host: "yfn-us.example.com:8443", want: "ring"},
		{name: "trailing dot", host: "yfn-us.example.com.", want: "ring"},
		{name: "glob", host: "www.alt.example", want: "ring"},
		{name: "no match", host: "example.net", want: ""},
		{name: "empty host", host: "", want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := mascot.VariantFor(tt.host); got != tt.want {
				t.Fatalf("VariantFor(%q) = %q, want %q", tt.host, got, tt.want)
			}
		})
	}

	var nilMascot *Mascot
	if got := nilMascot.VariantFor("example.com"); got != "" {
		t.Fatalf("nil Mascot VariantFor() = %q, want empty", got)
	}
}
