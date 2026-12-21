package policy

import (
	"context"
	"net/http"
	"net/url"
	"strings"
)

type targetURLKey struct{}
type pinnedWeightKey struct{}
type pinnedHostKey struct{}

// WithTargetURL marks u as the URL that path and query rules must evaluate for
// this request. Handlers use it when they have already resolved the protected
// target (a stored redirect at redemption, a make-challenge target) but the
// request URL itself describes an Anubis endpoint.
func WithTargetURL(ctx context.Context, u *url.URL) context.Context {
	if u == nil {
		return ctx
	}
	return context.WithValue(ctx, targetURLKey{}, u)
}

// TargetURL returns the target installed by WithTargetURL.
func TargetURL(ctx context.Context) (*url.URL, bool) {
	u, ok := ctx.Value(targetURLKey{}).(*url.URL)
	return u, ok && u != nil
}

// WithPinnedWeight records the weight a challenge was issued under. Threshold
// rules use it instead of the weight derived from the current request so that
// header drift between issuance and redemption cannot change the policy tier.
func WithPinnedWeight(ctx context.Context, weight int) context.Context {
	return context.WithValue(ctx, pinnedWeightKey{}, weight)
}

// PinnedWeight returns the weight installed by WithPinnedWeight.
func PinnedWeight(ctx context.Context) (int, bool) {
	weight, ok := ctx.Value(pinnedWeightKey{}).(int)
	return weight, ok
}

// WithPinnedHost records the hostname a challenge was issued under. Domain
// rules use it at redemption so a client cannot change which domain-scoped
// rule applies by altering the redirect target.
func WithPinnedHost(ctx context.Context, host string) context.Context {
	if host == "" {
		return ctx
	}
	return context.WithValue(ctx, pinnedHostKey{}, host)
}

// PinnedHost returns the hostname installed by WithPinnedHost.
func PinnedHost(ctx context.Context) (string, bool) {
	host, ok := ctx.Value(pinnedHostKey{}).(string)
	return host, ok && host != ""
}

// RequestHostname returns the normalized hostname that domain-bound rules
// evaluate. An explicit target or pinned challenge host wins over the request
// URL because the challenge page and the pass-challenge endpoint live on the
// Anubis host, while the rules belong to the protected host. A challenge
// page's redirect target supplies that host even when PUBLIC_URL points at a
// different domain. In subrequest mode a proxy-forwarded host is preferred
// over the host Anubis itself was addressed with.
func RequestHostname(r *http.Request, subrequestMode bool) string {
	if r == nil {
		return ""
	}

	if host, ok := PinnedHost(r.Context()); ok {
		return normalizeHostname(host)
	}

	if target, ok := TargetURL(r.Context()); ok {
		if host := normalizeHostname(target.Hostname()); host != "" {
			return host
		}
	}

	if r.URL != nil && IsChallengePagePath(r.URL.Path) {
		if redir := redirectTarget(r.URL); redir != "" {
			if u, err := url.ParseRequestURI(redir); err == nil {
				if host := normalizeHostname(u.Hostname()); host != "" {
					return host
				}
			}
		}
	}

	if subrequestMode {
		if xfh := r.Header.Get("X-Forwarded-Host"); xfh != "" {
			first, _, _ := strings.Cut(xfh, ",")
			if host := normalizeHostname(first); host != "" {
				return host
			}
		}
	}

	return normalizeHostname(r.Host)
}

func normalizeHostname(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	host = requestHostname(host)
	return strings.TrimSuffix(strings.ToLower(host), ".")
}
