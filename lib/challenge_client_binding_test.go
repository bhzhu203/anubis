package lib

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/TecharoHQ/anubis/lib/challenge"
	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/policy"
	"github.com/TecharoHQ/anubis/lib/store"
	"github.com/TecharoHQ/anubis/lib/telemetry"
)

func bindingBool(v bool) *bool { return &v }

func bindingMode(v config.ChallengeBindingMode) *config.ChallengeBindingMode { return &v }

func bindingAction(v config.ChallengeBindingAction) *config.ChallengeBindingAction { return &v }

func bindingInt(v int) *int { return &v }

func bindingServer(binding *config.ChallengeBindingConfig) *Server {
	return &Server{policy: &policy.ParsedConfig{
		PassChallenge: &config.PassChallengeConfig{Binding: binding},
	}}
}

func TestCheckChallengeBinding(t *testing.T) {
	tests := []struct {
		name     string
		binding  *config.ChallengeBindingConfig
		meta     map[string]string
		ip       string
		ua       string
		asn      string
		wantUA   bool
		wantIP   bool
		wantASN  bool
		wantSkip string
	}{
		{
			name:    "off ignores everything",
			binding: nil,
			meta:    map[string]string{"User-Agent": "a", "X-Real-IP": "192.0.2.1", "ASN": "64500"},
			ip:      "198.51.100.1",
			ua:      "b",
			asn:     "64501",
		},
		{
			name:     "matching metadata",
			binding:  &config.ChallengeBindingConfig{},
			meta:     map[string]string{"User-Agent": "Mozilla/5.0", "X-Real-IP": "192.0.2.1"},
			ip:       "192.0.2.200",
			ua:       "Mozilla/5.0",
			wantSkip: "",
		},
		{
			name:     "user agent mismatch",
			binding:  &config.ChallengeBindingConfig{},
			meta:     map[string]string{"User-Agent": "Mozilla/5.0", "X-Real-IP": "192.0.2.1"},
			ip:       "192.0.2.1",
			ua:       "curl/8.0",
			wantUA:   true,
			wantSkip: "",
		},
		{
			name:     "missing metadata map",
			binding:  &config.ChallengeBindingConfig{},
			meta:     nil,
			ip:       "192.0.2.1",
			ua:       "Mozilla/5.0",
			wantSkip: "binding_metadata_missing",
		},
		{
			name:     "missing original user agent",
			binding:  &config.ChallengeBindingConfig{},
			meta:     map[string]string{"User-Agent": "", "X-Real-IP": "192.0.2.1"},
			ip:       "192.0.2.1",
			ua:       "Mozilla/5.0",
			wantSkip: "binding_user_agent_missing",
		},
		{
			name:     "missing current user agent",
			binding:  &config.ChallengeBindingConfig{},
			meta:     map[string]string{"User-Agent": "Mozilla/5.0", "X-Real-IP": "192.0.2.1"},
			ip:       "192.0.2.1",
			ua:       "",
			wantSkip: "binding_user_agent_missing",
		},
		{
			name:     "user agent check disabled",
			binding:  &config.ChallengeBindingConfig{CheckUserAgent: bindingBool(false)},
			meta:     map[string]string{"User-Agent": "Mozilla/5.0", "X-Real-IP": "192.0.2.1"},
			ip:       "192.0.2.1",
			ua:       "curl/8.0",
			wantSkip: "",
		},
		{
			name:     "different network",
			binding:  &config.ChallengeBindingConfig{},
			meta:     map[string]string{"User-Agent": "Mozilla/5.0", "X-Real-IP": "192.0.2.1"},
			ip:       "198.51.100.1",
			ua:       "Mozilla/5.0",
			wantIP:   true,
			wantSkip: "",
		},
		{
			name:     "exact prefix mismatch",
			binding:  &config.ChallengeBindingConfig{IPv4Prefix: bindingInt(32)},
			meta:     map[string]string{"User-Agent": "Mozilla/5.0", "X-Real-IP": "192.0.2.1"},
			ip:       "192.0.2.2",
			ua:       "Mozilla/5.0",
			wantIP:   true,
			wantSkip: "",
		},
		{
			name:     "ipv4 mapped is equal to ipv4",
			binding:  &config.ChallengeBindingConfig{},
			meta:     map[string]string{"User-Agent": "Mozilla/5.0", "X-Real-IP": "::ffff:192.0.2.1"},
			ip:       "192.0.2.200",
			ua:       "Mozilla/5.0",
			wantSkip: "",
		},
		{
			name:     "address family mismatch",
			binding:  &config.ChallengeBindingConfig{},
			meta:     map[string]string{"User-Agent": "Mozilla/5.0", "X-Real-IP": "192.0.2.1"},
			ip:       "2001:db8::1",
			ua:       "Mozilla/5.0",
			wantIP:   true,
			wantSkip: "",
		},
		{
			name:     "ipv6 same prefix",
			binding:  &config.ChallengeBindingConfig{},
			meta:     map[string]string{"User-Agent": "Mozilla/5.0", "X-Real-IP": "2001:db8:abcd::1"},
			ip:       "2001:db8:abcd:1234::9",
			ua:       "Mozilla/5.0",
			wantSkip: "",
		},
		{
			name:     "ipv6 different prefix",
			binding:  &config.ChallengeBindingConfig{},
			meta:     map[string]string{"User-Agent": "Mozilla/5.0", "X-Real-IP": "2001:db8:abcd::1"},
			ip:       "2001:db8:ffff::1",
			ua:       "Mozilla/5.0",
			wantIP:   true,
			wantSkip: "",
		},
		{
			name:     "invalid original ip",
			binding:  &config.ChallengeBindingConfig{},
			meta:     map[string]string{"User-Agent": "Mozilla/5.0", "X-Real-IP": "not-an-ip"},
			ip:       "192.0.2.1",
			ua:       "Mozilla/5.0",
			wantSkip: "binding_ip_invalid",
		},
		{
			name:     "missing current ip",
			binding:  &config.ChallengeBindingConfig{},
			meta:     map[string]string{"User-Agent": "Mozilla/5.0", "X-Real-IP": "192.0.2.1"},
			ip:       "",
			ua:       "Mozilla/5.0",
			wantSkip: "binding_ip_missing",
		},
		{
			name:     "ip check disabled",
			binding:  &config.ChallengeBindingConfig{CheckIP: bindingBool(false)},
			meta:     map[string]string{"User-Agent": "Mozilla/5.0", "X-Real-IP": "192.0.2.1"},
			ip:       "198.51.100.1",
			ua:       "Mozilla/5.0",
			wantSkip: "",
		},
		{
			name:     "asn check off by default",
			binding:  &config.ChallengeBindingConfig{},
			meta:     map[string]string{"User-Agent": "Mozilla/5.0", "X-Real-IP": "192.0.2.1", "ASN": "64500"},
			ip:       "192.0.2.1",
			ua:       "Mozilla/5.0",
			asn:      "64501",
			wantSkip: "",
		},
		{
			name:     "asn match",
			binding:  &config.ChallengeBindingConfig{CheckASN: bindingBool(true)},
			meta:     map[string]string{"User-Agent": "Mozilla/5.0", "X-Real-IP": "192.0.2.1", "ASN": "64500"},
			ip:       "192.0.2.1",
			ua:       "Mozilla/5.0",
			asn:      "64500",
			wantSkip: "",
		},
		{
			name:     "asn mismatch despite matching ip",
			binding:  &config.ChallengeBindingConfig{CheckASN: bindingBool(true)},
			meta:     map[string]string{"User-Agent": "Mozilla/5.0", "X-Real-IP": "192.0.2.1", "ASN": "64500"},
			ip:       "192.0.2.1",
			ua:       "Mozilla/5.0",
			asn:      "64501",
			wantASN:  true,
			wantSkip: "",
		},
		{
			name:     "asn and ip mismatch",
			binding:  &config.ChallengeBindingConfig{CheckASN: bindingBool(true)},
			meta:     map[string]string{"User-Agent": "Mozilla/5.0", "X-Real-IP": "192.0.2.1", "ASN": "64500"},
			ip:       "198.51.100.1",
			ua:       "Mozilla/5.0",
			asn:      "64501",
			wantIP:   true,
			wantASN:  true,
			wantSkip: "",
		},
		{
			name:     "missing original asn",
			binding:  &config.ChallengeBindingConfig{CheckASN: bindingBool(true)},
			meta:     map[string]string{"User-Agent": "Mozilla/5.0", "X-Real-IP": "192.0.2.1"},
			ip:       "192.0.2.1",
			ua:       "Mozilla/5.0",
			asn:      "64500",
			wantSkip: "binding_asn_missing",
		},
		{
			name:     "missing current asn",
			binding:  &config.ChallengeBindingConfig{CheckASN: bindingBool(true)},
			meta:     map[string]string{"User-Agent": "Mozilla/5.0", "X-Real-IP": "192.0.2.1", "ASN": "64500"},
			ip:       "192.0.2.1",
			ua:       "Mozilla/5.0",
			wantSkip: "binding_asn_missing",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := bindingServer(tt.binding)
			chall := &challenge.Challenge{Metadata: tt.meta}
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tt.ip != "" {
				req.Header.Set("X-Real-IP", tt.ip)
			}
			if tt.ua != "" {
				req.Header.Set("User-Agent", tt.ua)
			}
			if tt.asn != "" {
				req = req.WithContext(context.WithValue(req.Context(), asnContextKey, asnInfo{ASN: tt.asn, Description: "test"}))
			}

			verdict := srv.checkChallengeBinding(chall, req)
			if verdict.UAMismatch != tt.wantUA {
				t.Errorf("UAMismatch = %v, wanted %v", verdict.UAMismatch, tt.wantUA)
			}
			if verdict.IPMismatch != tt.wantIP {
				t.Errorf("IPMismatch = %v, wanted %v", verdict.IPMismatch, tt.wantIP)
			}
			if verdict.ASNMismatch != tt.wantASN {
				t.Errorf("ASNMismatch = %v, wanted %v", verdict.ASNMismatch, tt.wantASN)
			}
			if tt.wantSkip != "" {
				if !verdict.MetadataMissing {
					t.Error("wanted MetadataMissing")
				}
				if verdict.SkipReason != tt.wantSkip {
					t.Errorf("SkipReason = %q, wanted %q", verdict.SkipReason, tt.wantSkip)
				}
			}
			if tt.wantSkip == "" && verdict.MetadataMissing {
				t.Errorf("unexpected MetadataMissing: %q", verdict.SkipReason)
			}
		})
	}
}

func storedChallenge(t *testing.T, srv *Server, id string) challenge.Challenge {
	t.Helper()
	j := store.JSON[challenge.Challenge]{Underlying: srv.store}
	chall, err := j.Get(context.Background(), "challenge:"+id)
	if err != nil {
		t.Fatalf("can't read stored challenge: %v", err)
	}
	return chall
}

func TestBindingMonitorRecordsWithoutEnforcing(t *testing.T) {
	tel := telemetry.New(&config.Telemetry{Enabled: true}, nil)
	srv := spawnAnubis(t, Options{
		Next:      http.NewServeMux(),
		Policy:    loadPolicies(t, "testdata/zero_difficulty.yaml", 0),
		Telemetry: tel,
	})
	srv.policy.PassChallenge = &config.PassChallengeConfig{
		Binding: &config.ChallengeBindingConfig{Mode: bindingMode(config.ChallengeBindingModeMonitor)},
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	chall := issueChallengeRaw(t, ts, "192.0.2.1", "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0")
	rec := submitChallengeRaw(t, srv, chall, "198.51.100.7", "curl/8.0")

	if rec.Code != http.StatusFound {
		t.Fatalf("monitor mode should not enforce, got %d", rec.Code)
	}
	if authCookie(srv, rec.Result()) == nil {
		t.Fatal("monitor mode should mint an auth cookie")
	}
	if !storedChallenge(t, srv, chall.ID).Spent {
		t.Fatal("a successful redemption should consume the challenge")
	}

	totals := tel.Snapshot().Totals
	if totals.BindingUserAgentMismatch != 1 || totals.BindingIPMismatch != 1 {
		t.Fatalf("unexpected binding totals: %#v", totals)
	}
	if totals.Passes != 1 {
		t.Fatalf("wanted one pass, got %#v", totals)
	}
}

func TestBindingEnforceMismatch(t *testing.T) {
	tests := []struct {
		name       string
		action     config.ChallengeBindingAction
		wantStatus int
		wantSpent  bool
	}{
		{name: "deny", action: config.ChallengeBindingActionDeny, wantStatus: http.StatusForbidden, wantSpent: true},
		{name: "rechallenge", action: config.ChallengeBindingActionRechallenge, wantStatus: http.StatusFound, wantSpent: true},
		{name: "default action is rechallenge", action: "", wantStatus: http.StatusFound, wantSpent: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tel := telemetry.New(&config.Telemetry{Enabled: true}, nil)
			srv := spawnAnubis(t, Options{
				Next:      http.NewServeMux(),
				Policy:    loadPolicies(t, "testdata/zero_difficulty.yaml", 0),
				Telemetry: tel,
			})
			binding := &config.ChallengeBindingConfig{Mode: bindingMode(config.ChallengeBindingModeEnforce)}
			if tt.action != "" {
				binding.Action = bindingAction(tt.action)
			}
			srv.policy.PassChallenge = &config.PassChallengeConfig{Binding: binding}
			ts := httptest.NewServer(srv)
			t.Cleanup(ts.Close)

			chall := issueChallengeRaw(t, ts, "192.0.2.1", "Mozilla/5.0")
			rec := submitChallengeRaw(t, srv, chall, "198.51.100.7", "curl/8.0")

			if rec.Code != tt.wantStatus {
				t.Fatalf("wanted %d, got %d", tt.wantStatus, rec.Code)
			}
			if authCookie(srv, rec.Result()) != nil {
				t.Fatal("enforced mismatch minted an auth cookie")
			}
			if got := storedChallenge(t, srv, chall.ID).Spent; got != tt.wantSpent {
				t.Fatalf("Spent = %v, wanted %v", got, tt.wantSpent)
			}
			totals := tel.Snapshot().Totals
			if totals.BindingUserAgentMismatch != 1 || totals.BindingIPMismatch != 1 {
				t.Fatalf("unexpected binding totals: %#v", totals)
			}
		})
	}
}

func TestBindingEnforceMatchingPasses(t *testing.T) {
	tel := telemetry.New(&config.Telemetry{Enabled: true}, nil)
	srv := spawnAnubis(t, Options{
		Next:      http.NewServeMux(),
		Policy:    loadPolicies(t, "testdata/zero_difficulty.yaml", 0),
		Telemetry: tel,
	})
	srv.policy.PassChallenge = &config.PassChallengeConfig{
		Binding: &config.ChallengeBindingConfig{Mode: bindingMode(config.ChallengeBindingModeEnforce)},
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	chall := issueChallengeRaw(t, ts, "192.0.2.1", "Mozilla/5.0")
	rec := submitChallengeRaw(t, srv, chall, "192.0.2.200", "Mozilla/5.0")

	if rec.Code != http.StatusFound {
		t.Fatalf("wanted 302, got %d", rec.Code)
	}
	if authCookie(srv, rec.Result()) == nil {
		t.Fatal("matching metadata should mint an auth cookie")
	}
	if !storedChallenge(t, srv, chall.ID).Spent {
		t.Fatal("successful redemption should consume the challenge")
	}
	totals := tel.Snapshot().Totals
	if totals.BindingUserAgentMismatch != 0 || totals.BindingIPMismatch != 0 {
		t.Fatalf("unexpected binding totals: %#v", totals)
	}
}

func TestBindingFailOpen(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*challenge.Challenge)
		ip     string
		ua     string
		skip   string
	}{
		{
			name:   "missing metadata",
			mutate: func(c *challenge.Challenge) { c.Metadata = nil },
			ip:     "198.51.100.7",
			ua:     "curl/8.0",
			skip:   "binding_metadata_missing",
		},
		{
			name:   "missing user agent",
			mutate: func(c *challenge.Challenge) { c.Metadata["User-Agent"] = "" },
			ip:     "192.0.2.1",
			ua:     "curl/8.0",
			skip:   "binding_user_agent_missing",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tel := telemetry.New(&config.Telemetry{Enabled: true}, nil)
			srv := spawnAnubis(t, Options{
				Next:      http.NewServeMux(),
				Policy:    loadPolicies(t, "testdata/zero_difficulty.yaml", 0),
				Telemetry: tel,
			})
			srv.policy.PassChallenge = &config.PassChallengeConfig{
				Binding: &config.ChallengeBindingConfig{
					Mode:   bindingMode(config.ChallengeBindingModeEnforce),
					Action: bindingAction(config.ChallengeBindingActionDeny),
				},
			}
			ts := httptest.NewServer(srv)
			t.Cleanup(ts.Close)

			chall := issueChallengeRaw(t, ts, "192.0.2.1", "Mozilla/5.0")
			setStoredChallenge(t, srv, chall.ID, tt.mutate)

			rec := submitChallengeRaw(t, srv, chall, tt.ip, tt.ua)
			if rec.Code != http.StatusFound {
				t.Fatalf("fail-open should pass, got %d", rec.Code)
			}
			if authCookie(srv, rec.Result()) == nil {
				t.Fatal("fail-open should mint an auth cookie")
			}
			totals := tel.Snapshot().Totals
			if totals.BindingMetadataMissing != 1 {
				t.Fatalf("wanted one metadata-missing event, got %#v", totals)
			}
			if totals.BindingUserAgentMismatch != 0 || totals.BindingIPMismatch != 0 {
				t.Fatalf("unexpected mismatch totals: %#v", totals)
			}
		})
	}
}

func TestBindingPrefixAndFamily(t *testing.T) {
	tests := []struct {
		name       string
		binding    *config.ChallengeBindingConfig
		issueIP    string
		submitIP   string
		wantStatus int
	}{
		{
			name:       "same 24 passes",
			binding:    &config.ChallengeBindingConfig{Mode: bindingMode(config.ChallengeBindingModeEnforce)},
			issueIP:    "192.0.2.1",
			submitIP:   "192.0.2.200",
			wantStatus: http.StatusFound,
		},
		{
			name: "exact 32 rejects",
			binding: &config.ChallengeBindingConfig{
				Mode:       bindingMode(config.ChallengeBindingModeEnforce),
				Action:     bindingAction(config.ChallengeBindingActionDeny),
				IPv4Prefix: bindingInt(32),
			},
			issueIP:    "192.0.2.1",
			submitIP:   "192.0.2.2",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "ipv4 mapped passes",
			binding:    &config.ChallengeBindingConfig{Mode: bindingMode(config.ChallengeBindingModeEnforce)},
			issueIP:    "::ffff:192.0.2.1",
			submitIP:   "192.0.2.200",
			wantStatus: http.StatusFound,
		},
		{
			name: "family mismatch rejects",
			binding: &config.ChallengeBindingConfig{
				Mode:   bindingMode(config.ChallengeBindingModeEnforce),
				Action: bindingAction(config.ChallengeBindingActionDeny),
			},
			issueIP:    "192.0.2.1",
			submitIP:   "2001:db8::1",
			wantStatus: http.StatusForbidden,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := spawnAnubis(t, Options{Next: http.NewServeMux(), Policy: loadPolicies(t, "testdata/zero_difficulty.yaml", 0)})
			srv.policy.PassChallenge = &config.PassChallengeConfig{Binding: tt.binding}
			ts := httptest.NewServer(srv)
			t.Cleanup(ts.Close)

			chall := issueChallengeRaw(t, ts, tt.issueIP, "Mozilla/5.0")
			rec := submitChallengeRaw(t, srv, chall, tt.submitIP, "Mozilla/5.0")

			if rec.Code != tt.wantStatus {
				t.Fatalf("wanted %d, got %d", tt.wantStatus, rec.Code)
			}
			if tt.wantStatus == http.StatusForbidden && authCookie(srv, rec.Result()) != nil {
				t.Fatal("rejected binding minted an auth cookie")
			}
			if tt.wantStatus == http.StatusForbidden && !storedChallenge(t, srv, chall.ID).Spent {
				t.Fatal("rejected binding should consume the challenge")
			}
			if tt.wantStatus == http.StatusFound && authCookie(srv, rec.Result()) == nil {
				t.Fatal("matching binding should mint an auth cookie")
			}
		})
	}
}

func TestBindingConcurrentReplay(t *testing.T) {
	srv := spawnAnubis(t, Options{Next: http.NewServeMux(), Policy: loadPolicies(t, "testdata/zero_difficulty.yaml", 0)})
	srv.policy.PassChallenge = &config.PassChallengeConfig{
		InvalidChallengeStatus: config.InvalidChallengeStatusRedirect,
		Binding: &config.ChallengeBindingConfig{
			Mode:   bindingMode(config.ChallengeBindingModeEnforce),
			Action: bindingAction(config.ChallengeBindingActionRechallenge),
		},
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	chall := issueChallengeRaw(t, ts, "192.0.2.1", "Mozilla/5.0")

	var accepted atomic.Int32
	var wg sync.WaitGroup
	total := 32
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rec := submitChallengeRaw(t, srv, chall, fmt.Sprintf("198.51.100.%d", i+1), "Mozilla/5.0")
			if authCookie(srv, rec.Result()) != nil {
				accepted.Add(1)
			}
			if rec.Code != http.StatusFound {
				t.Errorf("goroutine %d got %d, wanted 302", i, rec.Code)
			}
		}(i)
	}
	wg.Wait()

	if got := accepted.Load(); got != 0 {
		t.Fatalf("binding mismatch minted %d auth cookies", got)
	}
}
