package policy

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/internal"
	"github.com/TecharoHQ/anubis/lib/policy/checker"
	"github.com/gaissmai/bart"
)

var (
	ErrMisconfiguration = errors.New("[unexpected] policy: administrator misconfiguration")
	// ErrInvalidRequestPath marks a path taken from the request (the URL, a
	// forwarded URI header, or the redir target) that cannot be evaluated.
	// Unlike ErrMisconfiguration this is caused by client input, so callers
	// should reject it as a bad request instead of a server error.
	ErrInvalidRequestPath = errors.New("policy: invalid request path")
)

type RemoteAddrChecker struct {
	prefixTable *bart.Lite
	hash        string
}

func NewRemoteAddrChecker(cidrs []string) (checker.Impl, error) {
	table := new(bart.Lite)

	for _, cidr := range cidrs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, fmt.Errorf("%w: range %s not parsing: %w", ErrMisconfiguration, cidr, err)
		}

		table.Insert(prefix)
	}

	return &RemoteAddrChecker{
		prefixTable: table,
		hash:        internal.FastHash(strings.Join(cidrs, ",")),
	}, nil
}

func (rac *RemoteAddrChecker) Check(r *http.Request) (bool, error) {
	host := r.Header.Get("X-Real-IP")
	if host == "" {
		return false, fmt.Errorf("%w: header X-Real-IP is not set", ErrMisconfiguration)
	}

	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false, fmt.Errorf("%w: %s is not an IP address: %w", ErrMisconfiguration, host, err)
	}

	// Convert IPv4-mapped IPv6 addresses to IPv4
	if addr.Is6() && addr.Is4In6() {
		addr = addr.Unmap()
	}

	return rac.prefixTable.Contains(addr), nil
}

func (rac *RemoteAddrChecker) Hash() string {
	return rac.hash
}

type HeaderMatchesChecker struct {
	header string
	regexp *regexp.Regexp
	hash   string
}

func NewUserAgentChecker(rexStr string) (checker.Impl, error) {
	return NewHeaderMatchesChecker("User-Agent", rexStr)
}

func NewHeaderMatchesChecker(header, rexStr string) (checker.Impl, error) {
	rex, err := regexp.Compile(strings.TrimSpace(rexStr))
	if err != nil {
		return nil, fmt.Errorf("%w: regex %s failed parse: %w", ErrMisconfiguration, rexStr, err)
	}
	return &HeaderMatchesChecker{strings.TrimSpace(header), rex, internal.FastHash(header + ": " + rexStr)}, nil
}

func (hmc *HeaderMatchesChecker) Check(r *http.Request) (bool, error) {
	values := r.Header.Values(hmc.header)
	for _, value := range values {
		if hmc.regexp.MatchString(value) {
			return true, nil
		}
	}
	if hmc.regexp.MatchString(strings.Join(values, ",")) {
		return true, nil
	}

	return false, nil
}

func (hmc *HeaderMatchesChecker) Hash() string {
	return hmc.hash
}

type PathChecker struct {
	regexp         *regexp.Regexp
	hash           string
	subRequestMode bool
}

func NewPathChecker(rexStr string, subrequestMode bool) (checker.Impl, error) {
	rex, err := regexp.Compile(strings.TrimSpace(rexStr))
	if err != nil {
		return nil, fmt.Errorf("%w: regex %s failed parse: %w", ErrMisconfiguration, rexStr, err)
	}
	return &PathChecker{rex, internal.FastHash(rexStr), subrequestMode}, nil
}

func (pc *PathChecker) Check(r *http.Request) (bool, error) {
	if target := policyTargetURL(r); target != nil {
		return pc.regexp.MatchString(pathForPolicy(target.Path)), nil
	}

	if pc.subRequestMode {
		if originalUrl := originalURI(r); originalUrl != "" {
			if parsed, err := url.ParseRequestURI(originalUrl); err == nil {
				originalUrl = parsed.Path
			}
			if pc.regexp.MatchString(pathForPolicy(originalUrl)) {
				return true, nil
			}
		}
	}

	if pc.regexp.MatchString(pathForPolicy(r.URL.Path)) {
		return true, nil
	}

	return false, nil
}

func (pc *PathChecker) Hash() string {
	return pc.hash
}

func NewHeaderExistsChecker(key string) checker.Impl {
	return headerExistsChecker{strings.TrimSpace(key)}
}

type headerExistsChecker struct {
	header string
}

func (hec headerExistsChecker) Check(r *http.Request) (bool, error) {
	for _, value := range r.Header.Values(hec.header) {
		if value != "" {
			return true, nil
		}
	}

	return false, nil
}

func (hec headerExistsChecker) Hash() string {
	return internal.FastHash(hec.header)
}

func NewHeadersChecker(headermap map[string]string) (checker.Impl, error) {
	var result checker.List
	var errs []error

	for key, rexStr := range headermap {
		if rexStr == ".*" {
			result = append(result, headerExistsChecker{strings.TrimSpace(key)})
			continue
		}

		rex, err := regexp.Compile(strings.TrimSpace(rexStr))
		if err != nil {
			errs = append(errs, fmt.Errorf("while compiling header %s regex %s: %w", key, rexStr, err))
			continue
		}

		result = append(result, &HeaderMatchesChecker{key, rex, internal.FastHash(key + ": " + rexStr)})
	}

	if len(errs) != 0 {
		return nil, errors.Join(errs...)
	}

	return result, nil
}

func (pc *ParsedConfig) ValidateRequestPath(r *http.Request) error {
	paths := []string{r.URL.Path}
	if pc.SubrequestMode {
		if original := originalURI(r); original != "" {
			u, err := url.ParseRequestURI(original)
			if err != nil {
				return fmt.Errorf("%w: X-Original-Uri is not a valid request URI", ErrInvalidRequestPath)
			}
			paths = append(paths, u.Path)
		}
	}
	if target := policyTargetURL(r); target != nil {
		paths = append(paths, target.Path)
	}
	for _, p := range paths {
		for segment := range strings.SplitSeq(p, "/") {
			if segment == "." || segment == ".." {
				return fmt.Errorf("%w: dot segment in %q", ErrInvalidRequestPath, p)
			}
		}
	}
	return nil
}

// originalURI returns the URI of the protected request that a reverse proxy
// forwarded in subrequest auth mode. Proxies disagree on the header name.
func originalURI(r *http.Request) string {
	if uri := r.Header.Get("X-Original-Uri"); uri != "" {
		return uri
	}
	return r.Header.Get("X-Forwarded-Uri")
}

// challengePagePath is where Anubis serves the challenge page.
func challengePagePath() string {
	return strings.TrimSuffix(anubis.BasePrefix, "/") + "/.within.website/"
}

// IsChallengePagePath reports whether p is the Anubis challenge page path.
func IsChallengePagePath(p string) bool {
	return strings.TrimSuffix(pathForPolicy(p), "/") == strings.TrimSuffix(pathForPolicy(challengePagePath()), "/")
}

// RawRedirectTarget recovers the redir parameter from a challenge page URL that
// a reverse proxy built by concatenating an unescaped target. The target's own
// '&' separators then live in the raw query string, and the normal query parser
// would truncate the target at the first one. Only values that already look
// like a URL are recovered; properly encoded values are left to the normal
// query parser.
func RawRedirectTarget(u *url.URL) (string, bool) {
	if u == nil {
		return "", false
	}

	raw, ok := strings.CutPrefix(u.RawQuery, "redir=")
	if !ok || raw == "" || strings.HasPrefix(raw, "//") {
		return "", false
	}

	lower := strings.ToLower(raw)
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return raw, true
	}

	return "", false
}

func redirectTarget(u *url.URL) string {
	if raw, ok := RawRedirectTarget(u); ok {
		return raw
	}
	return u.Query().Get("redir")
}

// policyTargetURL returns the URL that path-based rules should evaluate when r
// is an Anubis challenge page carrying a redir target, or nil otherwise.
//
// Cookies record the hash of the rule that issued the challenge, so the
// challenge page and the protected path must resolve to the same rule. In
// subrequest auth mode the challenge page lives at /.within.website/, which is
// usually covered by a different rule than the protected path, so evaluating
// the page path instead of its redir target causes an endless challenge loop.
// Nested challenge page URLs (old pages, hand-crafted links) are unwrapped for
// the same reason.
func policyTargetURL(r *http.Request) *url.URL {
	// A context target installed by Anubis wins over the request URL, but a
	// challenge page target still needs unwrapping so nested redir links keep
	// resolving to the page the client actually wants.
	if target, ok := TargetURL(r.Context()); ok && !IsChallengePagePath(target.Path) {
		return target
	}

	if r.URL == nil || !IsChallengePagePath(r.URL.Path) {
		return nil
	}

	pagePath := strings.TrimSuffix(pathForPolicy(challengePagePath()), "/")

	var target *url.URL
	u := r.URL
	for range 4 {
		redir := redirectTarget(u)
		if redir == "" {
			return target
		}
		next, err := url.ParseRequestURI(redir)
		if err != nil {
			return target
		}
		// Only follow same-origin targets. Challenge pages are reachable
		// without authentication, so evaluating a foreign target could turn an
		// allow rule into an open redirect. Some reverse proxies (notably for
		// HTTP/3) do not forward a Host header; in that case the origin cannot
		// be determined, so follow the target rather than breaking every
		// challenge.
		switch next.Scheme {
		case "", "http", "https":
		default:
			return target
		}
		host := requestHostname(r.Host)
		if next.Opaque != "" || (host != "" && next.Host != "" && !strings.EqualFold(next.Hostname(), host)) {
			return target
		}
		target = next
		u = next
		if strings.TrimSuffix(pathForPolicy(u.Path), "/") != pagePath {
			break
		}
	}
	return target
}

// requestHostname strips the port from an HTTP Host header value.
func requestHostname(host string) string {
	if u, err := url.Parse("//" + host); err == nil {
		return u.Hostname()
	}
	return host
}

// pathForPolicy collapses repeated slashes for rule evaluation without changing
// the path forwarded to the origin. Dot segments are rejected separately.
func pathForPolicy(p string) string {
	if !strings.Contains(p, "//") {
		return p
	}
	var result strings.Builder
	result.Grow(len(p))
	for i := range len(p) {
		if p[i] == '/' && i > 0 && p[i-1] == '/' {
			continue
		}
		result.WriteByte(p[i])
	}
	return result.String()
}
