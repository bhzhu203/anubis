package lib

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"cel.dev/cel-go/common/types"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/decaymap"
	"github.com/TecharoHQ/anubis/internal"
	"github.com/TecharoHQ/anubis/internal/dnsbl"
	"github.com/TecharoHQ/anubis/internal/ogtags"
	"github.com/TecharoHQ/anubis/lib/challenge"
	"github.com/TecharoHQ/anubis/lib/challenge/extension"
	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/localization"
	"github.com/TecharoHQ/anubis/lib/policy"
	"github.com/TecharoHQ/anubis/lib/policy/checker"
	"github.com/TecharoHQ/anubis/lib/store"

	// challenge implementations
	_ "github.com/TecharoHQ/anubis/lib/challenge/interactive"
	_ "github.com/TecharoHQ/anubis/lib/challenge/metarefresh"
	_ "github.com/TecharoHQ/anubis/lib/challenge/preact"
	_ "github.com/TecharoHQ/anubis/lib/challenge/proofofwork"
	_ "github.com/TecharoHQ/anubis/lib/challenge/wasm"

	// extension implementations
	_ "github.com/TecharoHQ/anubis/lib/challenge/extension/css-load"
)

type contextKey int

const asnContextKey contextKey = iota

type asnInfo struct {
	ASN         string
	Description string
}

func asnFromContext(ctx context.Context) (string, string) {
	if v, ok := ctx.Value(asnContextKey).(asnInfo); ok {
		return v.ASN, v.Description
	}
	return "", ""
}

var (
	challengesIssued = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "anubis_challenges_issued",
		Help: "The total number of challenges issued",
	}, []string{"method", "asn", "asn_description"})

	challengesValidated = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "anubis_challenges_validated",
		Help: "The total number of challenges validated",
	}, []string{"method", "asn", "asn_description"})

	droneBLHits = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "anubis_dronebl_hits",
		Help: "The total number of hits from DroneBL",
	}, []string{"status", "asn", "asn_description"})

	failedValidations = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "anubis_failed_validations",
		Help: "The total number of failed validations",
	}, []string{"method", "asn", "asn_description"})

	requestsProxied = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "anubis_proxied_requests_total",
		Help: "Number of requests proxied through Anubis to upstream targets",
	}, []string{"host", "asn", "asn_description"})

	requestsByASN = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "anubis_requests_by_asn_total",
		Help: "Number of requests by ASN",
	}, []string{"asn", "asn_description"})
)

type Server struct {
	challengeLocks         [256]sync.Mutex
	missingOriginalURIWarn sync.Once
	next                   http.Handler
	store                  store.Interface
	mux                    *http.ServeMux
	policy                 *policy.ParsedConfig
	OGTags                 *ogtags.OGTagCache
	logger                 *slog.Logger
	opts                   Options
	ed25519Priv            ed25519.PrivateKey
	hs512Secret            []byte
	escalations            *decaymap.Impl[string, int]
}

func (s *Server) getRequestLogger(r *http.Request) (*slog.Logger, *http.Request) {
	lg := internal.GetRequestLogger(s.logger, r)

	if s.policy.LogASN && s.policy.GeoIP.HasASN() {
		if addr, err := netip.ParseAddr(r.Header.Get("X-Real-IP")); err == nil {
			if asNumber, description, ok := s.policy.GeoIP.LookupASN(addr); ok {
				asn := strconv.FormatUint(uint64(asNumber), 10)
				lg = lg.With("asn", asNumber, "asn_description", description)
				requestsByASN.WithLabelValues(asn, description).Inc()
				r = r.WithContext(context.WithValue(r.Context(), asnContextKey, asnInfo{
					ASN:         asn,
					Description: description,
				}))
			}
		}
	}

	return lg, r
}

func (s *Server) getTokenKeyfunc() jwt.Keyfunc {
	// return ED25519 key if HS512 is not set
	if len(s.hs512Secret) == 0 {
		return func(token *jwt.Token) (any, error) {
			return s.ed25519Priv.Public().(ed25519.PublicKey), nil
		}
	} else {
		return func(token *jwt.Token) (any, error) {
			return s.hs512Secret, nil
		}
	}
}

func (s *Server) getChallenge(r *http.Request) (*challenge.Challenge, error) {
	id := r.FormValue("id")
	j := store.JSON[challenge.Challenge]{Underlying: s.store}

	chall, err := j.Get(r.Context(), "challenge:"+id)

	return &chall, err
}

// shouldRetryMissingTestCookie reports whether a client that reached
// PassChallenge without the verification cookie should be sent through a fresh
// challenge instead of being shown the cookies disabled error. Some browsers
// drop the verification cookie in edge cases such as an HTTP to HTTPS upgrade
// on the first navigation, and a fresh challenge then succeeds. See
// https://github.com/TecharoHQ/anubis/issues/1916
//
// A retry is only granted for a live, unspent challenge and at most once per
// client (IP address and User-Agent) per challenge lifetime, so clients that
// never send cookies get the error after one extra challenge instead of
// looping.
func (s *Server) shouldRetryMissingTestCookie(r *http.Request) bool {
	chall, err := s.getChallenge(r)
	if err != nil || chall.Spent {
		return false
	}

	key := "cookie-retry:" + internal.SHA256sum(r.Header.Get("X-Real-IP")+":"+r.Header.Get("User-Agent"))
	if _, err := s.store.Get(r.Context(), key); err == nil {
		return false
	}

	// Same lifetime as an issued challenge.
	return s.store.Set(r.Context(), key, []byte("1"), 30*time.Minute) == nil
}

// maxStoredRedirect bounds the redirect target saved with a challenge. bbolt
// inlines values up to 1 KiB, so staying well below that keeps most challenge
// records inline.
const maxStoredRedirect = 512

// challengeRedirectTarget returns the redirect target for a challenge issuance
// request and where it came from. Only the Anubis challenge page carries the
// original URL in its redir parameter; embedded challenges are served at the
// original URL, so the request URI is the target. This also keeps application
// query parameters named redir from being mistaken for the challenge target.
func (s *Server) challengeRedirectTarget(r *http.Request) (string, string) {
	if r.URL == nil {
		return "", ""
	}

	if !policy.IsChallengePagePath(r.URL.Path) {
		return r.URL.RequestURI(), "request_uri"
	}

	redir := r.FormValue("redir")
	source := "client"
	if raw, ok := policy.RawRedirectTarget(r.URL); ok {
		redir, source = raw, "client_raw"
	}
	if redir == "" {
		redir = r.URL.RequestURI()
		source = "request_uri"
	}

	if _, err := s.validateRedirect(redir); err != nil {
		return "", ""
	}

	return redir, source
}

func (s *Server) issueChallenge(ctx context.Context, r *http.Request, lg *slog.Logger, cr policy.CheckResult, rule *policy.Bot) (*challenge.Challenge, error) {
	redir, redirSource := s.challengeRedirectTarget(r)
	return s.issueChallengeWithRedirect(ctx, r, lg, cr, rule, redir, redirSource)
}

func (s *Server) issueChallengeWithRedirect(ctx context.Context, r *http.Request, lg *slog.Logger, cr policy.CheckResult, rule *policy.Bot, redir, redirSource string) (*challenge.Challenge, error) {
	if cr.Rule != config.RuleChallenge {
		slog.ErrorContext(ctx, "this should be impossible, asked to issue a challenge but the rule is not a challenge rule", "cr", cr, "rule", rule)
		//return nil, errors.New("[unexpected] this codepath should be impossible, asked to issue a challenge for a non-challenge rule")
	}

	if rule.Challenge == nil {
		rule.Challenge = &config.ChallengeRules{
			Difficulty: s.policy.DefaultDifficulty,
			Algorithm:  config.DefaultAlgorithm,
		}
	}

	rule = s.escalateChallengeRule(ctx, lg, r.Header.Get("User-Agent"), rule)

	id, err := uuid.NewV7()
	if err != nil {
		return nil, err
	}
	idStr := id.String()

	var randomData = make([]byte, 64)
	if _, err := rand.Read(randomData); err != nil {
		return nil, err
	}

	if _, err := s.validateRedirect(redir); err != nil {
		redir, redirSource = "", ""
	}
	storedRedir := ""
	if redir != "" && len(redir) <= maxStoredRedirect {
		storedRedir = redir
	}
	if redir != "" {
		lg.DebugContext(ctx, "challenge redirect target",
			"challenge", idStr,
			"redir_source", redirSource,
			"redir_len", len(redir),
			"has_query", strings.Contains(redir, "?"),
			"stored", storedRedir != "",
		)
	}

	asn, _ := asnFromContext(ctx)
	chall := challenge.Challenge{
		ID:             idStr,
		Method:         rule.Challenge.Algorithm,
		RandomData:     hex.EncodeToString(randomData),
		IssuedAt:       time.Now(),
		Difficulty:     rule.Challenge.Difficulty,
		Weight:         &cr.Weight,
		PolicyRuleHash: rule.Hash(),
		RedirectURL:    storedRedir,
		Host:           policy.RequestHostname(r, s.policy.SubrequestMode),
		Extensions:     slices.Clone(rule.Challenge.Extensions),
		Metadata: map[string]string{
			"User-Agent": r.Header.Get("User-Agent"),
			"X-Real-IP":  r.Header.Get("X-Real-IP"),
			"Referer":    r.Header.Get("Referer"),
			"ASN":        asn,
		},
	}

	j := store.JSON[challenge.Challenge]{Underlying: s.store}
	if err := j.Set(ctx, "challenge:"+idStr, chall, 30*time.Minute); err != nil {
		s.opts.Telemetry.RecordStoreError(r, idStr)
		return nil, err
	}

	lg.InfoContext(ctx, "new challenge issued", "challenge", idStr, "weight", cr.Weight)
	s.opts.Telemetry.RecordIssued(r)

	return &chall, err
}

func (s *Server) hydrateChallengeRule(rule *policy.Bot, chall *challenge.Challenge, lg *slog.Logger) *policy.Bot {
	if chall == nil {
		return rule
	}

	if rule == nil {
		rule = &policy.Bot{
			Rules: &checker.List{},
		}
	} else {
		copiedRule := *rule
		if rule.Challenge != nil {
			copiedChallenge := *rule.Challenge
			copiedChallenge.Extensions = slices.Clone(rule.Challenge.Extensions)
			copiedRule.Challenge = &copiedChallenge
		}
		rule = &copiedRule
	}

	if chall.Difficulty == 0 {
		// fall back to whatever the policy currently says or the global default
		if rule.Challenge != nil && rule.Challenge.Difficulty != 0 {
			chall.Difficulty = rule.Challenge.Difficulty
		} else {
			chall.Difficulty = s.policy.DefaultDifficulty
		}
	}

	if rule.Challenge == nil {
		lg.Warn("rule missing challenge configuration; using stored challenge metadata", "rule", rule.Name)
		rule.Challenge = &config.ChallengeRules{}
	}

	if rule.Challenge.Difficulty != chall.Difficulty {
		lg.Debug("using the difficulty stored with the challenge", "rule", rule.Name, "policy", rule.Challenge.Difficulty, "stored", chall.Difficulty)
		rule.Challenge.Difficulty = chall.Difficulty
	}
	if rule.Challenge.ReportAs != 0 {
		s.logger.Warn("[DEPRECATION] the report_as field in this bot rule is deprecated, see https://github.com/TecharoHQ/anubis/issues/1310 for more information", "bot_name", rule.Name, "difficulty", rule.Challenge.Difficulty, "report_as", rule.Challenge.ReportAs)
	}
	if chall.Method != "" {
		// The stored method and difficulty describe what the client was asked
		// to solve. A policy change between issuance and redemption must not
		// change the strength required to redeem the outstanding challenge.
		rule.Challenge.Algorithm = chall.Method
	}

	return rule
}

func (s *Server) maybeReverseProxyHttpStatusOnly(w http.ResponseWriter, r *http.Request) {
	s.maybeReverseProxy(w, r, true)
}

func (s *Server) maybeReverseProxyOrPage(w http.ResponseWriter, r *http.Request) {
	s.maybeReverseProxy(w, r, false)
}

const (
	downstreamRiskRuleHeader   = "X-Anubis-Rule"
	downstreamRiskActionHeader = "X-Anubis-Action"
	downstreamRiskStatusHeader = "X-Anubis-Status"
)

func isDownstreamRiskHeader(name string) bool {
	switch http.CanonicalHeaderKey(name) {
	case downstreamRiskRuleHeader, downstreamRiskActionHeader, downstreamRiskStatusHeader:
		return true
	}
	return false
}

func removeDownstreamRiskConnectionTokens(header http.Header) {
	connectionValues := header.Values("Connection")
	header.Del("Connection")
	for _, value := range connectionValues {
		var remaining []string
		for token := range strings.SplitSeq(value, ",") {
			token = strings.TrimSpace(token)
			if token == "" || isDownstreamRiskHeader(token) {
				continue
			}
			remaining = append(remaining, token)
		}
		if len(remaining) != 0 {
			header.Add("Connection", strings.Join(remaining, ", "))
		}
	}
}

func setDownstreamRiskHeaders(header http.Header, cr policy.CheckResult, status string) {
	removeDownstreamRiskConnectionTokens(header)
	header.Set(downstreamRiskRuleHeader, cr.Name)
	header.Set(downstreamRiskActionHeader, string(cr.Rule))
	if status == "" {
		header.Del(downstreamRiskStatusHeader)
		return
	}
	header.Set(downstreamRiskStatusHeader, status)
}

func (s *Server) maybeReverseProxy(w http.ResponseWriter, r *http.Request, httpStatusOnly bool) {
	lg, r := s.getRequestLogger(r)

	// Adjust cookie path if base prefix is not empty
	cookiePath := "/"
	if anubis.BasePrefix != "" {
		cookiePath = strings.TrimSuffix(anubis.BasePrefix, "/") + "/"
	}

	cr, rule, err := s.check(r, lg)
	if err != nil {
		lg.ErrorContext(r.Context(), "check failed", "err", err)
		localizer := localization.GetLocalizer(r)
		if errors.Is(err, policy.ErrInvalidRequestPath) {
			s.respondWithStatus(w, r, localizer.T("invalid_redirect"), "", http.StatusBadRequest)
			return
		}
		s.respondWithError(w, r, fmt.Sprintf("%s \"maybeReverseProxy\"", localizer.T("internal_server_error")), makeCode(err))
		return
	}

	lg = lg.With("check_result", cr)
	{
		asn, asnDesc := asnFromContext(r.Context())
		policy.Applications.WithLabelValues(cr.Name, string(cr.Rule), asn, asnDesc).Add(1)
	}

	ip := r.Header.Get("X-Real-IP")

	if s.handleDNSBL(w, r, ip, lg) {
		return
	}

	if s.checkRules(w, r, cr, lg, rule) {
		return
	}

	if ckie, _ := s.findAuthorizingAuthCookie(r, rule); ckie == nil {
		// Don't clear cookies when none are present: this response can land
		// after a concurrent pass-challenge issued a valid one and would delete
		// it. See https://github.com/TecharoHQ/anubis/issues/1314
		lg.DebugContext(r.Context(), "no auth cookie satisfies the current rule", "path", r.URL.Path)
		s.clearRejectedAuthCookies(w, r, rule, cookiePath)
		s.RenderIndex(w, r, cr, rule, httpStatusOnly)
		return
	}

	s.restoreOriginalReferer(w, r, cookiePath)

	setDownstreamRiskHeaders(r.Header, cr, "PASS")
	s.ServeHTTPNext(w, r)
}

// restoreOriginalReferer looks for the one-shot cookie set by PassChallenge and, if
// present, overwrites the request's Referer header with the value it carries before
// the request is proxied upstream. The cookie only survives the single redirect from
// PassChallenge back to the original URL, so this only ever fires for that one request.
func (s *Server) restoreOriginalReferer(w http.ResponseWriter, r *http.Request, cookiePath string) {
	ckie, err := s.getCookie(r, anubis.OriginalRefererCookieName)
	if err != nil || ckie.Value == "" {
		return
	}

	s.ClearCookie(w, CookieOpts{Name: anubis.OriginalRefererCookieName, Path: cookiePath, Host: r.Host})

	if referer, err := url.QueryUnescape(ckie.Value); err == nil {
		r.Header.Set("Referer", referer)
	}
}

func (s *Server) checkRules(w http.ResponseWriter, r *http.Request, cr policy.CheckResult, lg *slog.Logger, rule *policy.Bot) bool {
	// Adjust cookie path if base prefix is not empty
	cookiePath := "/"
	if anubis.BasePrefix != "" {
		cookiePath = strings.TrimSuffix(anubis.BasePrefix, "/") + "/"
	}

	localizer := localization.GetLocalizer(r)

	switch cr.Rule {
	case config.RuleAllow:
		lg.DebugContext(r.Context(), "allowing traffic to origin (explicit)")
		setDownstreamRiskHeaders(r.Header, cr, "")
		s.ServeHTTPNext(w, r)
		return true
	case config.RuleDeny:
		s.ClearCookie(w, CookieOpts{Path: cookiePath, Host: r.Host})
		lg.InfoContext(r.Context(), "explicit deny")
		if rule == nil {
			lg.ErrorContext(r.Context(), "rule is nil, cannot calculate checksum")
			s.respondWithError(w, r, fmt.Sprintf("%s \"maybeReverseProxy.RuleDeny\"", localizer.T("internal_server_error")), makeCode(ErrActualAnubisBug))
			return true
		}
		hash := rule.Hash()

		lg.DebugContext(r.Context(), "rule hash", "hash", hash)
		s.respondWithStatus(w, r, fmt.Sprintf("%s %s", localizer.T("access_denied"), hash), "", s.policy.StatusCodes.Deny)
		return true
	case config.RuleChallenge:
		lg.DebugContext(r.Context(), "challenge requested")
	case config.RuleBenchmark:
		lg.DebugContext(r.Context(), "serving benchmark page")
		s.RenderBench(w, r)
		return true
	default:
		s.ClearCookie(w, CookieOpts{Path: cookiePath, Host: r.Host})
		lg.ErrorContext(r.Context(), "CONFIG ERROR: unknown rule", "rule", cr.Rule)
		s.respondWithError(w, r, fmt.Sprintf("%s \"maybeReverseProxy.Rules\"", localizer.T("internal_server_error")), makeCode(ErrActualAnubisBug))
		return true
	}
	return false
}

func (s *Server) handleDNSBL(w http.ResponseWriter, r *http.Request, ip string, lg *slog.Logger) bool {
	return s.handleDNSBLWithLookup(w, r, ip, lg, dnsbl.Lookup)
}

func (s *Server) handleDNSBLWithLookup(w http.ResponseWriter, r *http.Request, ip string, lg *slog.Logger, lookup func(string) (dnsbl.DroneBLResponse, error)) bool {
	db := &store.JSON[dnsbl.DroneBLResponse]{Underlying: s.store, Prefix: "dronebl:"}
	if s.policy.DNSBL && ip != "" {
		resp, err := db.Get(r.Context(), ip)
		if err != nil {
			lg.DebugContext(r.Context(), "looking up ip in dnsbl")
			resp, err = lookup(ip)
			if err != nil {
				lg.ErrorContext(r.Context(), "can't look up ip in dnsbl", "err", err)
				s.respondWithStatus(w, r, localization.GetLocalizer(r).T("internal_server_error"), "", http.StatusServiceUnavailable)
				return true
			}
			_ = db.Set(r.Context(), ip, resp, 24*time.Hour) // worst case we do the dns lookup again
			asn, asnDesc := asnFromContext(r.Context())
			droneBLHits.WithLabelValues(resp.String(), asn, asnDesc).Inc()
		}

		if resp != dnsbl.AllGood {
			lg.InfoContext(r.Context(), "DNSBL hit", "status", resp.String())
			localizer := localization.GetLocalizer(r)
			s.respondWithStatus(w, r, fmt.Sprintf("%s: %s, %s https://dronebl.org/lookup?ip=%s",
				localizer.T("dronebl_entry"),
				resp.String(),
				localizer.T("see_dronebl_lookup"),
				ip), "", s.policy.StatusCodes.Deny)
			return true
		}
	}
	return false
}

func (s *Server) MakeChallenge(w http.ResponseWriter, r *http.Request) {
	if !prepareChallengeForm(w, r) {
		return
	}
	defer cleanupChallengeForm(r)
	lg, r := s.getRequestLogger(r)
	localizer := localization.GetLocalizer(r)

	redir := r.FormValue("redir")
	if redir == "" {
		w.WriteHeader(http.StatusBadRequest)
		encoder := json.NewEncoder(w)
		lg.ErrorContext(r.Context(), "invalid invocation of MakeChallenge", "redir", redir)
		if err := encoder.Encode(struct {
			Error string `json:"error"`
		}{
			Error: localizer.T("invalid_invocation"),
		}); err != nil {
			s.logger.DebugContext(r.Context(), "can't write invalid invocation error to client, did they disconnect?", "err", err)
		}
		return
	}

	if target, err := url.ParseRequestURI(redir); err == nil {
		r = r.WithContext(policy.WithTargetURL(r.Context(), target))
	}
	r.URL.Path = redir

	encoder := json.NewEncoder(w)
	cr, rule, err := s.check(r, lg)
	if err != nil {
		lg.ErrorContext(r.Context(), "check failed", "err", err)
		if errors.Is(err, policy.ErrInvalidRequestPath) {
			w.WriteHeader(http.StatusBadRequest)
			if err := encoder.Encode(struct {
				Error string `json:"error"`
			}{
				Error: localizer.T("invalid_redirect"),
			}); err != nil {
				lg.ErrorContext(r.Context(), "failed to encode error response", "err", err)
			}
			return
		}
		s.logServerError(r, http.StatusInternalServerError, fmt.Sprintf("%s \"makeChallenge\"", localizer.T("internal_server_error")), "", err)
		w.WriteHeader(http.StatusInternalServerError)
		err := encoder.Encode(struct {
			Error string `json:"error"`
		}{
			Error: fmt.Sprintf("%s \"makeChallenge\"", localizer.T("internal_server_error")),
		})
		if err != nil {
			lg.ErrorContext(r.Context(), "failed to encode error response", "err", err)
			w.WriteHeader(http.StatusInternalServerError)
		}
		return
	}
	lg = lg.With("check_result", cr)

	chall, err := s.issueChallengeWithRedirect(r.Context(), r, lg, cr, rule, redir, "client")
	if err != nil {
		lg.ErrorContext(r.Context(), "failed to fetch or issue challenge", "err", err)
		s.logServerError(r, http.StatusInternalServerError, fmt.Sprintf("%s \"makeChallenge\"", localizer.T("internal_server_error")), "", err)
		w.WriteHeader(http.StatusInternalServerError)
		err := encoder.Encode(struct {
			Error string `json:"error"`
		}{
			Error: fmt.Sprintf("%s \"makeChallenge\"", localizer.T("internal_server_error")),
		})
		if err != nil {
			lg.ErrorContext(r.Context(), "failed to encode error response", "err", err)
			w.WriteHeader(http.StatusInternalServerError)
		}
		return
	}

	s.SetCookie(w, CookieOpts{Host: r.Host, Name: anubis.TestCookieName, Value: chall.ID})

	err = encoder.Encode(struct {
		Rules     *config.ChallengeRules `json:"rules"`
		Challenge string                 `json:"challenge"`
		ID        string                 `json:"id"`
	}{
		Rules:     rule.Challenge,
		Challenge: chall.RandomData,
		ID:        chall.ID,
	})
	if err != nil {
		lg.ErrorContext(r.Context(), "failed to encode challenge", "err", err)
		s.logServerError(r, http.StatusInternalServerError, fmt.Sprintf("%s \"makeChallenge\"", localizer.T("internal_server_error")), "", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	lg.DebugContext(r.Context(), "made challenge", "challenge", chall, "rules", rule.Challenge, "cr", cr)
	{
		asn, asnDesc := asnFromContext(r.Context())
		challengesIssued.WithLabelValues("api", asn, asnDesc).Inc()
	}
}

func (s *Server) validateExtension(name string, r *http.Request, lg *slog.Logger, in *challenge.ValidateInput) error {
	ext, ok := extension.Get(name)
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownChallengeExtension, name)
	}
	return ext.Validate(r, lg, in)
}

// challengeRuleMismatch reports why a stored challenge cannot be redeemed against
// the currently matching rule, or "" if it can.
func challengeRuleMismatch(cr policy.CheckResult, rule *policy.Bot, chall *challenge.Challenge) string {
	switch {
	case cr.Rule != config.RuleChallenge:
		return "not_a_challenge"
	case rule == nil:
		return "no_matching_rule"
	case rule.Challenge == nil:
		return "rule_has_no_challenge"
	case chall.PolicyRuleHash != rule.Hash():
		return "policy_rule_changed"
	case chall.Method != rule.Challenge.Algorithm:
		return "method_changed"
	case chall.Difficulty != rule.Challenge.Difficulty:
		return "difficulty_changed"
	case !slices.Equal(chall.Extensions, rule.Challenge.Extensions):
		return "extensions_changed"
	default:
		return ""
	}
}

// mismatchNotHarder reports whether the challenge the client solved satisfies
// the current rule's requirements. metarefresh is weaker than any proof of
// work, and proof-of-work methods are compared by work within the same method.
func mismatchNotHarder(cr policy.CheckResult, rule *policy.Bot, chall *challenge.Challenge) bool {
	if cr.Rule != config.RuleChallenge || rule == nil || rule.Challenge == nil {
		return false
	}
	return challengeAtLeastAsHard(chall.Method, chall.Difficulty, chall.Extensions, rule.Challenge)
}

// mismatchRechallengeTTL bounds how long a client is offered a replacement
// challenge after its solved challenge no longer matches the current rule.
const mismatchRechallengeTTL = 2 * time.Minute

// shouldRechallengeMismatch reports whether the client should be sent through
// one fresh challenge under the current rule instead of an error page. Only
// challenge rules are retried, and the retry cookie bounds the loop to one
// replacement challenge per client.
func (s *Server) shouldRechallengeMismatch(r *http.Request, cr policy.CheckResult, redirURL *url.URL) bool {
	if s.policy.PassChallenge.GetMismatch().GetAction() != config.ChallengeMismatchActionRechallenge {
		return false
	}
	if cr.Rule != config.RuleChallenge || s.isChallengeEndpoint(redirURL) {
		return false
	}
	_, err := s.getCookie(r, anubis.RuleRetryCookieName)
	return errors.Is(err, http.ErrNoCookie)
}

func (s *Server) PassChallenge(w http.ResponseWriter, r *http.Request) {
	if !prepareChallengeForm(w, r) {
		return
	}
	defer cleanupChallengeForm(r)
	lg, r := s.getRequestLogger(r)
	localizer := localization.GetLocalizer(r)

	redir := r.FormValue("redir")
	redirURL, err := s.validateRedirect(redir)
	if err == nil && (redir == "" || (redirURL.Scheme == "" && !strings.HasPrefix(redir, "/"))) {
		err = ErrInvalidRedirect
	}
	if err != nil {
		s.rejectRedirect(w, r, err)
		return
	}

	// Adjust cookie path if base prefix is not empty
	cookiePath := "/"
	if anubis.BasePrefix != "" {
		cookiePath = strings.TrimSuffix(anubis.BasePrefix, "/") + "/"
	}

	if _, err := s.getCookie(r, anubis.TestCookieName); errors.Is(err, http.ErrNoCookie) {
		s.ClearCookie(w, CookieOpts{Path: cookiePath, Host: r.Host})
		s.ClearCookie(w, CookieOpts{Name: anubis.TestCookieName, Host: r.Host})
		if s.shouldRetryMissingTestCookie(r) {
			lg.DebugContext(r.Context(), "verification cookie missing, retrying with a fresh challenge")
			http.Redirect(w, r, redir, http.StatusFound)
			return
		}
		lg.WarnContext(r.Context(), "user has cookies disabled, this is not an anubis bug")
		// The client failed to return the verification cookie, so this request
		// cannot be verified. That is a client-side condition, not a server
		// error, so answer with 400 instead of logging it as a 500.
		s.respondWithStatus(w, r, localizer.T("cookies_disabled"), "", http.StatusBadRequest)
		return
	}

	// used by the path checker rule
	r = r.WithContext(policy.WithTargetURL(r.Context(), redirURL))
	r.URL = redirURL

	cr, rule, err := s.check(r, lg)
	if err != nil {
		lg.ErrorContext(r.Context(), "check failed", "err", err)
		if errors.Is(err, policy.ErrInvalidRequestPath) {
			s.respondWithStatus(w, r, localizer.T("invalid_redirect"), "", http.StatusBadRequest)
			return
		}
		s.respondWithError(w, r, fmt.Sprintf("%s \"passChallenge\"", localizer.T("internal_server_error")), makeCode(err))
		return
	}
	lg = lg.With("check_result", cr)

	lockIndex := sha256.Sum256([]byte(r.FormValue("id")))
	lock := &s.challengeLocks[lockIndex[0]]
	lock.Lock()
	defer lock.Unlock()

	chall, err := s.getChallenge(r)
	if err != nil {
		s.opts.Telemetry.RecordChallengeLookup(r, r.FormValue("id"), err)
		lg.ErrorContext(r.Context(), "getChallenge failed", "err", err)
		if errors.Is(err, store.ErrNotFound) && s.respondChallengeUnavailable(w, r, lg, rule, redir, redirURL, "not_found", "challenge_not_found") {
			return
		}
		s.respondWithError(w, r, fmt.Sprintf("%s: %s", localizer.T("internal_server_error"), "getChallenge failed"), makeCode(err))
		return
	}

	// Redemption requests carry different headers and cookies than the request
	// that issued the challenge, so WEIGH rules can put the client in a
	// different threshold bucket and a rewritten redirect can select a
	// different domain rule. Re-evaluate with the weight and host recorded at
	// issuance, which is what the client's page promised.
	recheck := false
	if chall.Host != "" {
		if host := policy.RequestHostname(r, s.policy.SubrequestMode); host != chall.Host {
			lg.DebugContext(r.Context(), "using the host stored with the challenge", "evaluated", host, "stored", chall.Host)
			recheck = true
		}
		r = r.WithContext(policy.WithPinnedHost(r.Context(), chall.Host))
	}
	if chall.Weight != nil {
		r = r.WithContext(policy.WithPinnedWeight(r.Context(), *chall.Weight))
		if *chall.Weight != cr.Weight {
			lg.DebugContext(r.Context(), "using the weight stored with the challenge", "evaluated", cr.Weight, "stored", *chall.Weight)
			recheck = true
		}
	}
	if recheck {
		cr, rule, err = s.check(r, lg)
		if err != nil {
			lg.ErrorContext(r.Context(), "check failed with the weight stored with the challenge", "err", err)
			if errors.Is(err, policy.ErrInvalidRequestPath) {
				s.respondWithStatus(w, r, localizer.T("invalid_redirect"), "", http.StatusBadRequest)
				return
			}
			s.respondWithError(w, r, fmt.Sprintf("%s \"passChallenge\"", localizer.T("internal_server_error")), makeCode(err))
			return
		}
		lg = lg.With("check_result", cr)
	}

	// Prefer the target stored when the challenge was issued. Clients can lose
	// or truncate redir (stale cached JS, hand-built requests), which used to
	// send visitors to the wrong page and could even fail the policy check.
	redirSource := "client"
	if chall.RedirectURL != "" && chall.RedirectURL != redir {
		storedURL, storedErr := s.validateRedirect(chall.RedirectURL)
		if storedErr == nil {
			lg.InfoContext(r.Context(), "using the redirect target stored with the challenge",
				"challenge", chall.ID,
				"client_redir_len", len(redir),
				"client_has_query", strings.Contains(redir, "?"),
				"stored_redir_len", len(chall.RedirectURL),
				"stored_has_query", strings.Contains(chall.RedirectURL, "?"),
			)

			redir, redirURL = chall.RedirectURL, storedURL
			redirSource = "stored"

			// Re-evaluate the policy against the stored target so the pass
			// matches the rule the challenge was issued for.
			r = r.WithContext(policy.WithTargetURL(r.Context(), redirURL))
			r.URL = redirURL
			cr, rule, err = s.check(r, lg)
			if err != nil {
				lg.ErrorContext(r.Context(), "check failed for the stored redirect target", "err", err)
				if errors.Is(err, policy.ErrInvalidRequestPath) {
					s.respondWithStatus(w, r, localizer.T("invalid_redirect"), "", http.StatusBadRequest)
					return
				}
				s.respondWithError(w, r, fmt.Sprintf("%s \"passChallenge\"", localizer.T("internal_server_error")), makeCode(err))
				return
			}
			lg = lg.With("stored_check_result", cr)
		} else {
			lg.DebugContext(r.Context(), "stored redirect target is not usable", "challenge", chall.ID, "err", storedErr)
		}
	}

	if chall.Spent {
		s.opts.Telemetry.RecordDoubleSpend(r, chall.ID)
		lg.ErrorContext(r.Context(), "double spend prevented", "reason", "double_spend")
		if s.respondChallengeUnavailable(w, r, lg, rule, redir, redirURL, "double_spend", "challenge_already_used") {
			return
		}
		s.respondWithError(w, r, fmt.Sprintf("%s: %s", localizer.T("internal_server_error"), "double_spend"), "")
		return
	}

	if reason := challengeRuleMismatch(cr, rule, chall); reason != "" {
		storedRuleHash, storedMethod, storedDifficulty := chall.PolicyRuleHash, chall.Method, chall.Difficulty
		currentRuleHash, currentMethod, currentDifficulty := "", "", 0
		if rule != nil && rule.Challenge != nil {
			currentRuleHash, currentMethod, currentDifficulty = rule.Hash(), rule.Challenge.Algorithm, rule.Challenge.Difficulty
		}
		lg.InfoContext(r.Context(), "challenge rejected, policy no longer matches the one it was issued for",
			"challenge", chall.ID,
			"reason", reason,
			"stored_rule_hash", storedRuleHash,
			"stored_method", storedMethod,
			"stored_difficulty", storedDifficulty,
			"current_rule_hash", currentRuleHash,
			"current_method", currentMethod,
			"current_difficulty", currentDifficulty,
		)
		switch {
		case cr.Rule == config.RuleAllow && chall.Method != "":
			// The current request is allowed, so there is nothing left to gate.
			// Rejecting here would strand clients whose target was allowlisted
			// while their challenge was outstanding. Challenges without a
			// method cannot be validated and fall through to the normal
			// mismatch handling.
			lg.InfoContext(r.Context(), "challenge mismatch accepted, the current rule allows the request",
				"challenge", chall.ID,
				"reason", reason,
				"action", "accept",
			)
		case s.policy.PassChallenge.GetMismatch().GetAcceptIfNotHarder() && mismatchNotHarder(cr, rule, chall):
			lg.InfoContext(r.Context(), "challenge mismatch accepted, current rule is not harder",
				"challenge", chall.ID,
				"reason", reason,
				"action", "accept",
				"stored_difficulty", storedDifficulty,
				"current_difficulty", currentDifficulty,
			)
		case s.shouldRechallengeMismatch(r, cr, redirURL):
			lg.InfoContext(r.Context(), "challenge mismatch, offering a replacement challenge",
				"challenge", chall.ID,
				"reason", reason,
				"action", "rechallenge",
			)
			httpOnly, sameSite := true, http.SameSiteLaxMode
			s.SetCookie(w, CookieOpts{
				Name:     anubis.RuleRetryCookieName,
				Value:    "1",
				Path:     cookiePath,
				Host:     r.Host,
				Expiry:   mismatchRechallengeTTL,
				HttpOnly: &httpOnly,
				SameSite: &sameSite,
			})
			http.Redirect(w, r, challengePageURL(redir), http.StatusFound)
			return
		default:
			lg.InfoContext(r.Context(), "challenge mismatch, rejecting the submission",
				"challenge", chall.ID,
				"reason", reason,
				"action", "deny",
			)
			s.respondWithStatus(w, r, localizer.T("challenge_rule_mismatch"), "", http.StatusForbidden)
			return
		}
	}

	rule = s.hydrateChallengeRule(rule, chall, lg)

	if binding := s.policy.PassChallenge.GetBinding(); binding != nil {
		mode := binding.GetMode()
		if mode == config.ChallengeBindingModeMonitor || mode == config.ChallengeBindingModeEnforce {
			verdict := s.checkChallengeBinding(chall, r)
			if verdict.UAMismatch || verdict.IPMismatch || verdict.ASNMismatch || verdict.MetadataMissing {
				enforced := mode == config.ChallengeBindingModeEnforce && (verdict.UAMismatch || verdict.IPMismatch || verdict.ASNMismatch)
				s.opts.Telemetry.RecordBinding(r, chall.ID, verdict.UAMismatch, verdict.IPMismatch, verdict.ASNMismatch, verdict.MetadataMissing, verdict.SkipReason, enforced)

				if mode == config.ChallengeBindingModeMonitor {
					lg.DebugContext(r.Context(), "challenge binding mismatch (monitor)", "ua_mismatch", verdict.UAMismatch, "ip_mismatch", verdict.IPMismatch, "asn_mismatch", verdict.ASNMismatch, "skip_reason", verdict.SkipReason)
				} else if enforced {
					lg.InfoContext(r.Context(), "challenge binding mismatch (enforced)", "challenge", chall.ID, "ua_mismatch", verdict.UAMismatch, "ip_mismatch", verdict.IPMismatch, "asn_mismatch", verdict.ASNMismatch, "action", binding.GetAction())

					if s.bindingEscalationEnabled() {
						s.recordBindingViolation(r.Header.Get("User-Agent"))
					}

					chall.Spent = true
					j := store.JSON[challenge.Challenge]{Underlying: s.store}
					if err := j.Set(r.Context(), "challenge:"+chall.ID, *chall, 30*time.Minute); err != nil {
						s.opts.Telemetry.RecordStoreError(r, chall.ID)
						lg.DebugContext(r.Context(), "can't update information about challenge", "err", err)
						s.respondWithError(w, r, localizer.T("internal_server_error"), makeCode(err))
						return
					}

					s.clearAuthCookies(w, rule, CookieOpts{Path: cookiePath, Host: r.Host})
					s.ClearCookie(w, CookieOpts{Name: anubis.TestCookieName, Path: cookiePath, Host: r.Host})

					if binding.GetAction() == config.ChallengeBindingActionDeny {
						s.respondWithStatus(w, r, localizer.T("challenge_binding_failed"), makeCode(challenge.ErrFailed), http.StatusForbidden)
						return
					}

					http.Redirect(w, r, redir, http.StatusFound)
					return
				}
			}
		}
	}

	impl, ok := challenge.Get(chall.Method)
	if !ok {
		lg.ErrorContext(r.Context(), "check failed", "err", err)
		s.respondWithError(w, r, fmt.Sprintf("%s: %s", localizer.T("internal_server_error"), rule.Challenge.Algorithm), makeCode(ErrActualAnubisBug))
		return
	}

	lg = lg.With("challenge", chall.ID)

	in := &challenge.ValidateInput{
		Challenge: chall,
		Rule:      rule,
		Store:     s.store,
	}

	if err := impl.Validate(r, lg, in); err != nil {
		asn, asnDesc := asnFromContext(r.Context())
		failedValidations.WithLabelValues(rule.Challenge.Algorithm, asn, asnDesc).Inc()

		reason := "validation_error"
		switch {
		case errors.Is(err, challenge.ErrFailed):
			reason = "invalid_proof"
		case errors.Is(err, challenge.ErrInvalidFormat):
			reason = "invalid_format"
		case errors.Is(err, challenge.ErrMissingField):
			reason = "missing_field"
		}
		s.opts.Telemetry.RecordFailed(r, rule.Challenge.Algorithm, reason)

		var cerr *challenge.Error
		s.clearAuthCookies(w, rule, CookieOpts{Path: cookiePath, Host: r.Host})
		lg.DebugContext(r.Context(), "challenge validate call failed", "err", err)

		switch {
		case errors.As(err, &cerr):
			switch {
			case errors.Is(err, challenge.ErrFailed):
				lg.ErrorContext(r.Context(), "challenge failed", "err", err)
				s.respondWithStatus(w, r, cerr.PublicReason, makeCode(err), cerr.StatusCode)
				return
			case errors.Is(err, challenge.ErrInvalidFormat), errors.Is(err, challenge.ErrMissingField):
				lg.ErrorContext(r.Context(), "invalid challenge format", "err", err)
				// Missing or malformed submission fields are caused by the
				// client, so reject them as a bad request instead of a 500.
				s.respondWithStatus(w, r, cerr.PublicReason, makeCode(err), http.StatusBadRequest)
				return
			}
		}
		s.respondWithError(w, r, localizer.T("internal_server_error"), makeCode(err))
		return
	}

	for _, name := range chall.Extensions {
		if err := s.validateExtension(name, r, lg, in); err != nil {
			asn, asnDesc := asnFromContext(r.Context())
			failedValidations.WithLabelValues("extension/"+name, asn, asnDesc).Inc()
			s.opts.Telemetry.RecordExtensionFailure(r, rule.Challenge.Algorithm, name)
			s.clearAuthCookies(w, rule, CookieOpts{Path: cookiePath, Host: r.Host})
			lg.ErrorContext(r.Context(), "challenge extension failed", "extension", name, "err", err)

			var cerr *challenge.Error
			if errors.As(err, &cerr) {
				s.respondWithStatus(w, r, cerr.PublicReason, makeCode(err), cerr.StatusCode)
			} else {
				s.respondWithError(w, r, localizer.T("internal_server_error"), makeCode(err))
			}
			return
		}
	}

	chall.Spent = true
	j := store.JSON[challenge.Challenge]{Underlying: s.store}
	if err := j.Set(r.Context(), "challenge:"+chall.ID, *chall, 30*time.Minute); err != nil {
		s.opts.Telemetry.RecordStoreError(r, chall.ID)
		lg.DebugContext(r.Context(), "can't update information about challenge", "err", err)
		s.respondWithError(w, r, localizer.T("internal_server_error"), makeCode(err))
		return
	}

	lg.InfoContext(r.Context(), "challenge accepted")

	// generate JWT cookie
	var tokenString string

	// check if JWTRestrictionHeader is set and header is in request
	claims := jwt.MapClaims{
		"challenge":        chall.ID,
		"method":           rule.Challenge.Algorithm,
		"policyRule":       rule.Hash(),
		"action":           string(cr.Rule),
		"solvedDifficulty": chall.Difficulty,
		"solvedExtensions": slices.Clone(chall.Extensions),
	}
	if s.opts.JWTRestrictionHeader != "" {
		if r.Header.Get(s.opts.JWTRestrictionHeader) == "" {
			lg.ErrorContext(r.Context(), "JWTRestrictionHeader is set in config but not found in request, please check your reverse proxy config.")
			s.clearAuthCookies(w, rule, CookieOpts{Path: cookiePath, Host: r.Host})
			s.respondWithError(w, r, "failed to sign JWT", makeCode(err))
			return
		} else {
			claims["restriction"] = internal.SHA256sum(r.Header.Get(s.opts.JWTRestrictionHeader))
		}
	}
	if s.opts.DifficultyInJWT {
		claims["difficulty"] = rule.Challenge.Difficulty
	}

	authExpiration := rule.Challenge.GetCookieExpiration(s.opts.CookieExpiration)
	tokenString, err = s.signJWT(claims, authExpiration)

	if err != nil {
		lg.ErrorContext(r.Context(), "failed to sign JWT", "err", err)
		s.clearAuthCookies(w, rule, CookieOpts{Path: cookiePath, Host: r.Host})
		s.respondWithError(w, r, localizer.T("failed_to_sign_jwt"), makeCode(err))
		return
	}

	s.setAuthCookie(w, rule, CookieOpts{Path: cookiePath, Host: r.Host, Value: tokenString, Expiry: authExpiration})

	if _, err := s.getCookie(r, anubis.RuleRetryCookieName); err == nil {
		s.ClearCookie(w, CookieOpts{Name: anubis.RuleRetryCookieName, Path: cookiePath, Host: r.Host})
	}

	if origReferer := chall.Metadata["Referer"]; origReferer != "" {
		s.SetCookie(w, CookieOpts{
			Path:   cookiePath,
			Host:   r.Host,
			Name:   anubis.OriginalRefererCookieName,
			Value:  url.QueryEscape(origReferer),
			Expiry: 1 * time.Minute,
		})
	}

	{
		asn, asnDesc := asnFromContext(r.Context())
		challengesValidated.WithLabelValues(rule.Challenge.Algorithm, asn, asnDesc).Inc()
	}
	s.opts.Telemetry.RecordPassed(r, rule.Challenge.Algorithm, time.Since(chall.IssuedAt))
	lg.DebugContext(r.Context(), "challenge passed, redirecting to app")
	lg.DebugContext(r.Context(), "challenge redirect target resolved",
		"redir_source", redirSource,
		"redir_len", len(redir),
		"has_query", strings.Contains(redir, "?"),
	)
	http.Redirect(w, r, s.withRefererAttributionQuery(redir, chall.Metadata["Referer"], r.Host), http.StatusFound)
}

// respondChallengeUnavailable handles a missing or already-spent challenge
// according to passChallenge.invalidChallengeStatus. It returns false when the
// caller should keep the upstream HTTP 500 response.
//
// With invalidChallengeStatus 302 the client is sent back to the challenge page
// so it can solve a fresh challenge instead of being forwarded to the target.
// The corresponding auth cookie is only cleared when it does not already
// authorize this rule: deleting a pass that a concurrent successful submission
// just issued would kick a legitimate client, and a still-valid pass already
// lets the request through.
func (s *Server) respondChallengeUnavailable(w http.ResponseWriter, r *http.Request, lg *slog.Logger, rule *policy.Bot, redir string, redirURL *url.URL, reason, messageKey string) bool {
	status := s.policy.PassChallenge.GetInvalidChallengeStatus()
	if status != http.StatusBadRequest && status != http.StatusFound {
		return false
	}

	cookiePath := "/"
	if anubis.BasePrefix != "" {
		cookiePath = strings.TrimSuffix(anubis.BasePrefix, "/") + "/"
	}
	s.ClearCookie(w, CookieOpts{Name: anubis.TestCookieName, Path: cookiePath, Host: r.Host})

	if status == http.StatusBadRequest || s.isChallengeEndpoint(redirURL) {
		lg.InfoContext(r.Context(), "challenge unavailable", "reason", reason, "status", http.StatusBadRequest)
		s.respondWithStatus(w, r, localization.GetLocalizer(r).T(messageKey), makeCode(errors.New(reason)), http.StatusBadRequest)
		return true
	}

	if rule == nil || s.authCookieAuthorizes(r, rule) {
		lg.InfoContext(r.Context(), "challenge unavailable", "reason", reason, "status", http.StatusFound, "redirect", "target")
		http.Redirect(w, r, redir, http.StatusFound)
		return true
	}

	s.clearAuthCookies(w, rule, CookieOpts{Path: cookiePath, Host: r.Host})

	lg.InfoContext(r.Context(), "challenge unavailable", "reason", reason, "status", http.StatusFound, "redirect", "challenge_page")
	http.Redirect(w, r, challengePageURL(redir), http.StatusFound)
	return true
}

// authCookieAuthorizes reports whether r carries an auth cookie that would pass
// this rule, mirroring the checks made on protected requests.
func (s *Server) authCookieAuthorizes(r *http.Request, rule *policy.Bot) bool {
	ckie, _ := s.findAuthorizingAuthCookie(r, rule)
	return ckie != nil
}

// challengePageURL builds the same-origin challenge page URL for redir. The
// path checker unwraps redir, so the page is evaluated against the protected
// target and does not loop through this handler.
func challengePageURL(redir string) string {
	return strings.TrimSuffix(anubis.BasePrefix, "/") + "/.within.website/?redir=" + url.QueryEscape(redir)
}

func (s *Server) isChallengeEndpoint(u *url.URL) bool {
	if u == nil {
		return false
	}

	base := strings.TrimSuffix(anubis.BasePrefix, "/")
	return u.Path == base+anubis.APIPrefix+"pass-challenge" || u.Path == base+anubis.APIPrefix+"check"
}

// refererAttributionQueryParams lists query parameters that already carry
// campaign or referrer attribution. When the redirect target has any of these,
// withRefererAttributionQuery leaves it alone rather than overwrite genuine
// campaign data.
var refererAttributionQueryParams = []string{
	"ref", "source",
	"utm_source", "utm_medium", "utm_campaign", "utm_content", "utm_term",
	"gclid", "msclkid",
}

// withRefererAttributionQuery appends utm_source/utm_medium query parameters
// derived from the original external Referer to redir, so client-side analytics
// tools that fall back to query parameters when document.referrer is unusable
// (e.g. Plausible, GA4) can still attribute the visit. This exists because
// document.referrer itself cannot be fixed here: it reflects the browser's
// actual navigation history -- the challenge page -- and neither Anubis nor any
// page script can override it. Opt-in via PreserveRefererQueryParam since it
// changes the URL the visitor lands on. See
// https://github.com/TecharoHQ/anubis/issues/1596
func (s *Server) withRefererAttributionQuery(redir, origReferer, host string) string {
	if !s.opts.PreserveRefererQueryParam || origReferer == "" {
		return redir
	}

	refURL, err := url.Parse(origReferer)
	if err != nil || refURL.Host == "" || refURL.Host == host {
		return redir
	}

	u, err := url.Parse(redir)
	if err != nil {
		return redir
	}

	q := u.Query()
	for _, name := range refererAttributionQueryParams {
		if q.Has(name) {
			return redir
		}
	}

	q.Set("utm_source", refURL.Host)
	q.Set("utm_medium", "referral")
	u.RawQuery = q.Encode()
	return u.String()
}

func cr(name string, rule config.Rule, weight int) policy.CheckResult {
	return policy.CheckResult{
		Name:   name,
		Rule:   rule,
		Weight: weight,
	}
}

// Check evaluates the list of rules, and returns the result
func (s *Server) check(r *http.Request, lg *slog.Logger) (policy.CheckResult, *policy.Bot, error) {
	if err := s.policy.ValidateRequestPath(r); err != nil {
		return policy.CheckResult{}, nil, err
	}
	host := r.Header.Get("X-Real-IP")
	if host == "" {
		return decaymap.Zilch[policy.CheckResult](), nil, fmt.Errorf("[misconfiguration] X-Real-IP header is not set")
	}

	addr := net.ParseIP(host)
	if addr == nil {
		return decaymap.Zilch[policy.CheckResult](), nil, fmt.Errorf("[misconfiguration] %q is not an IP address", host)
	}

	if s.policy.SubrequestMode && r.URL != nil {
		checkPath := strings.TrimSuffix(anubis.BasePrefix, "/") + anubis.APIPrefix + "check"
		if r.URL.Path == checkPath && r.Header.Get("X-Original-Uri") == "" && r.Header.Get("X-Forwarded-Uri") == "" {
			s.missingOriginalURIWarn.Do(func() {
				lg.WarnContext(r.Context(), "subrequest mode is enabled but the original request URI was not forwarded; query and path rules fall back to the Anubis check endpoint", "missing_header", "X-Original-Uri", "fallback", true, "hint", "proxy_set_header X-Original-URI $request_uri")
			})
		}
	}

	weight := 0

	// Ranging by index keeps b from escaping to the heap on every iteration.
	for i := range s.policy.Bots {
		b := &s.policy.Bots[i]
		match, err := b.Rules.Check(r)
		if err != nil {
			return decaymap.Zilch[policy.CheckResult](), nil, fmt.Errorf("can't run check %s: %w", b.Name, err)
		}

		if match {
			switch b.Action {
			case config.RuleDeny, config.RuleAllow, config.RuleBenchmark, config.RuleChallenge:
				// Return a copy of the rule, as the shared policy must not be modified.
				bot := *b
				return cr("bot/"+b.Name, b.Action, weight), &bot, nil
			case config.RuleWeigh:
				lg.DebugContext(r.Context(), "adjusting weight", "name", b.Name, "delta", b.Weight.Adjust)
				asn, asnDesc := asnFromContext(r.Context())
				policy.Applications.WithLabelValues("bot/"+b.Name, "WEIGH", asn, asnDesc).Add(1)
				weight += b.Weight.Adjust
			}
		}
	}

	if pinned, ok := policy.PinnedWeight(r.Context()); ok {
		if pinned != weight {
			lg.DebugContext(r.Context(), "using the weight stored with the challenge", "evaluated", weight, "stored", pinned)
		}
		weight = pinned
	}

	for _, t := range s.policy.Thresholds {
		result, _, err := t.Program.ContextEval(r.Context(), &policy.ThresholdRequest{Weight: weight})
		if err != nil {
			lg.ErrorContext(r.Context(), "error when evaluating threshold expression", "expression", t.Expression.String(), "err", err)
			continue
		}

		var matches bool

		if val, ok := result.(types.Bool); ok {
			matches = bool(val)
		}

		if matches {
			challRules := t.Challenge
			if challRules == nil {
				// Non-CHALLENGE thresholds (ALLOW/DENY) don't have challenge config.
				// Use an empty struct so hydrateChallengeRule can fill from stored
				// challenge data during validation, rather than baking in defaults
				// that could mismatch the difficulty the client actually solved for.
				challRules = &config.ChallengeRules{}
			}
			identity, err := json.Marshal(t.Threshold)
			if err != nil {
				return policy.CheckResult{}, nil, err
			}
			return cr("threshold/"+t.Name, t.Action, weight), &policy.Bot{
				Name:      "threshold/" + t.Name + ":" + internal.FastHash(string(identity)),
				Action:    t.Action,
				Challenge: challRules,
				Rules:     &checker.List{},
			}, nil
		}
	}

	return cr("default/allow", config.RuleAllow, weight), &policy.Bot{
		Name:   "default/allow",
		Action: config.RuleAllow,
		Challenge: &config.ChallengeRules{
			Difficulty: s.policy.DefaultDifficulty,
			Algorithm:  config.DefaultAlgorithm,
		},
		Rules: &checker.List{},
	}, nil
}
