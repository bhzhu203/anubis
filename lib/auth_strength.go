package lib

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/internal"
	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/policy"
	"github.com/golang-jwt/jwt/v5"
)

const challengeMethodMetarefresh = "metarefresh"

// challengeAtLeastAsHard reports whether a challenge issued as (method,
// difficulty) with extensions satisfies current.
//
// Method ordering: a rule with no algorithm requires nothing, metarefresh is
// weaker than any proof of work, and proof-of-work methods are only comparable
// with themselves because fast and slow have different costs per leading zero.
// Within one method a higher difficulty is harder, which also keeps metarefresh
// wait times from being skipped.
func challengeAtLeastAsHard(method string, difficulty int, extensions []string, current *config.ChallengeRules) bool {
	if current == nil {
		return false
	}

	for _, ext := range current.Extensions {
		if !slices.Contains(extensions, ext) {
			return false
		}
	}

	switch {
	case method == current.Algorithm:
		return current.Difficulty <= difficulty
	case current.Algorithm == "":
		return true
	case method == challengeMethodMetarefresh:
		return false
	case current.Algorithm == challengeMethodMetarefresh:
		return true
	default:
		return false
	}
}

// claimsAuthorizeRule reports whether the claims in an auth cookie prove a
// solve that satisfies rule. Tokens issued before solvedDifficulty existed can
// only be matched against the exact rule hash they were issued for.
func claimsAuthorizeRule(claims jwt.MapClaims, rule *policy.Bot) bool {
	if rule == nil || rule.Challenge == nil {
		return false
	}

	difficulty, ok := claimInt(claims["solvedDifficulty"])
	if !ok {
		policyRule, _ := claims["policyRule"].(string)
		return policyRule == rule.Hash()
	}

	method, _ := claims["method"].(string)
	return challengeAtLeastAsHard(method, difficulty, claimStringSlice(claims["solvedExtensions"]), rule.Challenge)
}

func claimInt(value any) (int, bool) {
	switch n := value.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case int64:
		return int(n), true
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return 0, false
		}
		return int(i), true
	default:
		return 0, false
	}
}

func claimStringSlice(value any) []string {
	switch values := value.(type) {
	case []string:
		return values
	case []any:
		result := make([]string, 0, len(values))
		for _, value := range values {
			s, ok := value.(string)
			if !ok {
				return nil
			}
			result = append(result, s)
		}
		return result
	default:
		return nil
	}
}

var (
	errAuthCookieExpired  = errors.New("auth cookie expired")
	errAuthCookieClaims   = errors.New("auth cookie claims have an unexpected type")
	errAuthCookieNoClaims = errors.New("auth cookie does not carry a valid token")
)

// authCookieCandidates returns cookies that may carry a pass, preferring the
// cookie scoped to rule and the legacy unscoped cookie over passes issued for
// other rules.
func (s *Server) authCookieCandidates(r *http.Request, rule *policy.Bot) []*http.Cookie {
	scoped := s.authCookieName(rule)
	legacy := s.cookieName(anubis.CookieName)

	preferred := make([]*http.Cookie, 0, 2)
	var others []*http.Cookie
	for _, ckie := range r.Cookies() {
		switch {
		case ckie.Name == scoped || ckie.Name == legacy:
			preferred = append(preferred, ckie)
		case strings.HasPrefix(ckie.Name, legacy+"-"):
			others = append(others, ckie)
		}
	}

	return append(preferred, others...)
}

func (s *Server) parseAuthCookie(ckie *http.Cookie) (jwt.MapClaims, error) {
	if err := ckie.Valid(); err != nil {
		return nil, err
	}
	if time.Now().After(ckie.Expires) && !ckie.Expires.IsZero() {
		return nil, errAuthCookieExpired
	}

	token, err := jwt.ParseWithClaims(ckie.Value, jwt.MapClaims{}, s.getTokenKeyfunc(), jwt.WithExpirationRequired(), jwt.WithStrictDecoding())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errAuthCookieNoClaims, err)
	}
	if !token.Valid {
		return nil, errAuthCookieNoClaims
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errAuthCookieClaims
	}

	return claims, nil
}

// findAuthorizingAuthCookie returns the first auth cookie whose signed claims
// satisfy rule. A pass issued for a harder rule authorizes every rule it covers,
// so a weight change between requests no longer forces a new challenge.
func (s *Server) findAuthorizingAuthCookie(r *http.Request, rule *policy.Bot) (*http.Cookie, jwt.MapClaims) {
	if rule == nil {
		return nil, nil
	}

	restriction := ""
	if s.opts.JWTRestrictionHeader != "" {
		restriction = internal.SHA256sum(r.Header.Get(s.opts.JWTRestrictionHeader))
	}

	var lg *slog.Logger
	if s.logger != nil && s.logger.Enabled(r.Context(), slog.LevelDebug) {
		lg = internal.GetRequestLogger(s.logger, r).With("rule", rule.Hash())
	}

	reject := func(ckie *http.Cookie, reason string, err error) {
		if lg == nil {
			return
		}
		attrs := []any{"cookie", ckie.Name, "reason", reason}
		if err != nil {
			attrs = append(attrs, "err", err)
		}
		lg.DebugContext(r.Context(), "rejected auth cookie", attrs...)
	}

	for _, ckie := range s.authCookieCandidates(r, rule) {
		claims, err := s.parseAuthCookie(ckie)
		if err != nil {
			reject(ckie, "parse_error", err)
			continue
		}
		if restriction != "" && claims["restriction"] != restriction {
			reject(ckie, "restriction_mismatch", nil)
			continue
		}
		if !claimsAuthorizeRule(claims, rule) {
			reject(ckie, "rule_mismatch", nil)
			continue
		}
		return ckie, claims
	}

	return nil, nil
}

// clearRejectedAuthCookies removes only the auth cookies bound to rule: its
// scoped cookie and the legacy unscoped cookie. Passes for other rules are left
// alone so a challenge for one rule does not discard progress on another.
func (s *Server) clearRejectedAuthCookies(w http.ResponseWriter, r *http.Request, rule *policy.Bot, cookiePath string) {
	names := []string{s.authCookieName(rule)}
	if legacy := s.cookieName(anubis.CookieName); legacy != names[0] {
		names = append(names, legacy)
	}

	for _, name := range names {
		if _, err := r.Cookie(name); err == nil {
			s.clearCookieWithName(w, name, CookieOpts{Path: cookiePath, Host: r.Host})
		}
	}
}
