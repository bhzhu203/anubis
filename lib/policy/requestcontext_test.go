package policy

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/lib/config"
)

func TestTargetURLContext(t *testing.T) {
	target, err := url.Parse("/private/page?preview=1")
	if err != nil {
		t.Fatalf("can't parse target: %v", err)
	}

	req := &http.Request{URL: &url.URL{Path: anubis.APIPrefix + "make-challenge"}}
	req = req.WithContext(WithTargetURL(req.Context(), target))

	if got, ok := TargetURL(req.Context()); !ok || got.String() != target.String() {
		t.Fatalf("TargetURL() = (%v, %v), want (%v, true)", got, ok, target)
	}
	if got := policyTargetURL(req); got == nil || got.String() != target.String() {
		t.Fatalf("policyTargetURL() = %v, want the context target %v", got, target)
	}
}

func TestTargetURLContextOverridesChallengePage(t *testing.T) {
	target, err := url.Parse("/private/page")
	if err != nil {
		t.Fatalf("can't parse target: %v", err)
	}

	req, err := http.NewRequest(http.MethodGet, "https://example.com/.within.website/?redir=%2Fpublic", nil)
	if err != nil {
		t.Fatalf("can't make request: %v", err)
	}
	req = req.WithContext(WithTargetURL(req.Context(), target))

	if got := policyTargetURL(req); got == nil || got.Path != "/private/page" {
		t.Fatalf("policyTargetURL() = %v, want the context target", got)
	}
}

func TestTargetURLContextDoesNotHideNestedChallengePage(t *testing.T) {
	page, err := url.Parse("/.within.website/?redir=" + url.QueryEscape("/shop/rings"))
	if err != nil {
		t.Fatalf("can't parse challenge page: %v", err)
	}

	req, err := http.NewRequest(http.MethodGet, "https://example.com"+page.String(), nil)
	if err != nil {
		t.Fatalf("can't make request: %v", err)
	}
	req = req.WithContext(WithTargetURL(req.Context(), page))

	if got := policyTargetURL(req); got == nil || got.Path != "/shop/rings" {
		t.Fatalf("policyTargetURL() = %v, want the nested target /shop/rings", got)
	}
}

func TestPathCheckerUsesContextTarget(t *testing.T) {
	pc, err := NewPathChecker("^/private/", false)
	if err != nil {
		t.Fatalf("NewPathChecker: %v", err)
	}

	target, err := url.Parse("/private/page")
	if err != nil {
		t.Fatalf("can't parse target: %v", err)
	}

	req, err := http.NewRequest(http.MethodPost, "https://example.com/.within.website/x/cmd/anubis/api/make-challenge?redir=%2Fpublic", nil)
	if err != nil {
		t.Fatalf("can't make request: %v", err)
	}

	got, err := pc.Check(req)
	if err != nil {
		t.Fatalf("Check() returned error: %v", err)
	}
	if got {
		t.Fatal("path checker matched the endpoint instead of the context target")
	}

	req = req.WithContext(WithTargetURL(req.Context(), target))
	got, err = pc.Check(req)
	if err != nil {
		t.Fatalf("Check() with target returned error: %v", err)
	}
	if !got {
		t.Fatal("path checker did not match the context target")
	}
}

func TestCELQueryUsesContextTarget(t *testing.T) {
	cc, err := NewCELChecker(&config.ExpressionOrList{Expression: `query.exists(k, k == "preview")`}, newTestDNS(t), false)
	if err != nil {
		t.Fatalf("NewCELChecker: %v", err)
	}

	req, err := http.NewRequest(http.MethodPost, "https://example.com/.within.website/x/cmd/anubis/api/make-challenge?redir=%2Fpublic", nil)
	if err != nil {
		t.Fatalf("can't make request: %v", err)
	}

	got, err := cc.Check(req)
	if err != nil {
		t.Fatalf("Check() returned error: %v", err)
	}
	if got {
		t.Fatal("query rule matched the endpoint's own query")
	}

	target, err := url.Parse("/public?preview=1")
	if err != nil {
		t.Fatalf("can't parse target: %v", err)
	}
	req = req.WithContext(WithTargetURL(req.Context(), target))

	got, err = cc.Check(req)
	if err != nil {
		t.Fatalf("Check() with target returned error: %v", err)
	}
	if !got {
		t.Fatal("query rule did not see the context target's query")
	}
}

func TestWithTargetURLIgnoresNil(t *testing.T) {
	ctx := WithTargetURL(t.Context(), nil)
	if _, ok := TargetURL(ctx); ok {
		t.Fatal("WithTargetURL(nil) installed a target")
	}
}

func TestPinnedHost(t *testing.T) {
	ctx := t.Context()
	if _, ok := PinnedHost(ctx); ok {
		t.Fatal("PinnedHost() reported a host before one was set")
	}

	ctx = WithPinnedHost(ctx, "")
	if _, ok := PinnedHost(ctx); ok {
		t.Fatal("WithPinnedHost(\"\") installed a host")
	}

	ctx = WithPinnedHost(ctx, "shop.example.com")
	host, ok := PinnedHost(ctx)
	if !ok || host != "shop.example.com" {
		t.Fatalf("PinnedHost() = (%q, %v), want (%q, true)", host, ok, "shop.example.com")
	}
}

func TestRequestHostname(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://EXAMPLE.com:8443/path", nil)
	if err != nil {
		t.Fatalf("can't make request: %v", err)
	}

	if got := RequestHostname(req, false); got != "example.com" {
		t.Fatalf("RequestHostname() = %q, want example.com", got)
	}

	req.Host = ""
	if got := RequestHostname(req, false); got != "" {
		t.Fatalf("RequestHostname() with no host = %q, want empty", got)
	}
}

func TestPinnedWeight(t *testing.T) {
	ctx := t.Context()
	if _, ok := PinnedWeight(ctx); ok {
		t.Fatal("PinnedWeight() reported a weight before one was set")
	}

	ctx = WithPinnedWeight(ctx, 0)
	weight, ok := PinnedWeight(ctx)
	if !ok || weight != 0 {
		t.Fatalf("PinnedWeight() = (%d, %v), want (0, true)", weight, ok)
	}

	ctx = WithPinnedWeight(ctx, 42)
	if weight, ok := PinnedWeight(ctx); !ok || weight != 42 {
		t.Fatalf("PinnedWeight() = (%d, %v), want (42, true)", weight, ok)
	}
}
