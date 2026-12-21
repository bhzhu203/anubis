package policy

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/TecharoHQ/anubis/lib/config"
)

func TestDomainChecker(t *testing.T) {
	challengePage := "https://anubis.internal/.within.website/?redir=" + url.QueryEscape("https://shop.example.com/cart")

	tests := []struct {
		name       string
		cfg        *config.DomainRules
		subrequest bool
		url        string
		mutate     func(*http.Request) *http.Request
		want       bool
	}{
		{
			name: "include exact match",
			cfg:  &config.DomainRules{Include: []string{"example.com"}},
			url:  "https://example.com/",
			want: true,
		},
		{
			name: "include exact mismatch",
			cfg:  &config.DomainRules{Include: []string{"example.com"}},
			url:  "https://other.example/",
			want: false,
		},
		{
			name: "include wildcard matches subdomains",
			cfg:  &config.DomainRules{Include: []string{"*.example.com"}},
			url:  "https://a.b.example.com/",
			want: true,
		},
		{
			name: "include wildcard does not match the apex",
			cfg:  &config.DomainRules{Include: []string{"*.example.com"}},
			url:  "https://example.com/",
			want: false,
		},
		{
			name: "exclude match skips the rule",
			cfg:  &config.DomainRules{Exclude: []string{"api.example.com"}},
			url:  "https://api.example.com/",
			want: false,
		},
		{
			name: "exclude miss applies the rule",
			cfg:  &config.DomainRules{Exclude: []string{"api.example.com"}},
			url:  "https://www.example.com/",
			want: true,
		},
		{
			name: "host is lowercased and the port is ignored",
			cfg:  &config.DomainRules{Include: []string{"example.com"}},
			url:  "https://EXAMPLE.com:8443/",
			want: true,
		},
		{
			name: "trailing dot is ignored",
			cfg:  &config.DomainRules{Include: []string{"example.com"}},
			url:  "https://example.com/",
			mutate: func(r *http.Request) *http.Request {
				r.Host = "Example.COM.:8443"
				return r
			},
			want: true,
		},
		{
			name: "challenge page uses the redirect host",
			cfg:  &config.DomainRules{Include: []string{"shop.example.com"}},
			url:  challengePage,
			want: true,
		},
		{
			name: "context target wins over the request host",
			cfg:  &config.DomainRules{Include: []string{"shop.example.com"}},
			url:  "https://anubis.internal/api/check",
			mutate: func(r *http.Request) *http.Request {
				target, err := url.Parse("https://shop.example.com/cart")
				if err != nil {
					t.Fatal(err)
				}
				return r.WithContext(WithTargetURL(r.Context(), target))
			},
			want: true,
		},
		{
			name: "pinned host wins over the target and request host",
			cfg:  &config.DomainRules{Include: []string{"shop.example.com"}},
			url:  "https://anubis.internal/api/check",
			mutate: func(r *http.Request) *http.Request {
				target, err := url.Parse("https://other.example/cart")
				if err != nil {
					t.Fatal(err)
				}
				ctx := WithTargetURL(r.Context(), target)
				return r.WithContext(WithPinnedHost(ctx, "shop.example.com"))
			},
			want: true,
		},
		{
			name:       "subrequest mode prefers X-Forwarded-Host",
			cfg:        &config.DomainRules{Include: []string{"shop.example.com"}},
			subrequest: true,
			url:        "http://anubis.internal/.within.website/x/cmd/anubis/api/check",
			mutate: func(r *http.Request) *http.Request {
				r.Host = "anubis.internal"
				r.Header.Set("X-Forwarded-Host", "Shop.Example.com:8443, proxy.internal")
				return r
			},
			want: true,
		},
		{
			name:       "X-Forwarded-Host is ignored outside subrequest mode",
			cfg:        &config.DomainRules{Include: []string{"shop.example.com"}},
			subrequest: false,
			url:        "http://anubis.internal/",
			mutate: func(r *http.Request) *http.Request {
				r.Host = "anubis.internal"
				r.Header.Set("X-Forwarded-Host", "shop.example.com")
				return r
			},
			want: false,
		},
		{
			name: "missing host does not satisfy an include rule",
			cfg:  &config.DomainRules{Include: []string{"example.com"}},
			url:  "https://example.com/",
			mutate: func(r *http.Request) *http.Request {
				r.Host = ""
				return r
			},
			want: false,
		},
		{
			name: "missing host does not satisfy an exclude rule",
			cfg:  &config.DomainRules{Exclude: []string{"example.com"}},
			url:  "https://example.com/",
			mutate: func(r *http.Request) *http.Request {
				r.Host = ""
				return r
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			chk, err := NewDomainChecker(tt.cfg, tt.subrequest)
			if err != nil {
				t.Fatalf("NewDomainChecker() error: %v", err)
			}

			req, err := http.NewRequest(http.MethodGet, tt.url, nil)
			if err != nil {
				t.Fatalf("http.NewRequest() error: %v", err)
			}
			if tt.mutate != nil {
				req = tt.mutate(req)
			}

			got, err := chk.Check(req)
			if err != nil {
				t.Fatalf("Check() error: %v", err)
			}
			if got != tt.want {
				t.Errorf("Check() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDomainCheckerHash(t *testing.T) {
	mustChecker := func(t *testing.T, cfg *config.DomainRules) string {
		t.Helper()
		chk, err := NewDomainChecker(cfg, false)
		if err != nil {
			t.Fatalf("NewDomainChecker() error: %v", err)
		}
		return chk.Hash()
	}

	include := mustChecker(t, &config.DomainRules{Include: []string{"example.com"}})
	exclude := mustChecker(t, &config.DomainRules{Exclude: []string{"example.com"}})
	other := mustChecker(t, &config.DomainRules{Include: []string{"other.example"}})

	if include == exclude {
		t.Error("include and exclude rules have the same hash")
	}
	if include == other {
		t.Error("different domain patterns have the same hash")
	}
}
