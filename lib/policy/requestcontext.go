package policy

import (
	"context"
	"net/url"
)

type targetURLKey struct{}
type pinnedWeightKey struct{}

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
