package telemetry

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/store"
)

func testRequest(ip, ua string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if ip != "" {
		r.Header.Set("X-Real-IP", ip)
	}
	if ua != "" {
		r.Header.Set("User-Agent", ua)
	}
	return r
}

func testTelemetryConfig() *config.Telemetry {
	return &config.Telemetry{
		Enabled:       true,
		MaxNetworks:   8,
		MaxEvents:     16,
		MaxUserAgents: 8,
		TopN:          8,
		RuntimeStats:  ptr(false),
	}
}

func ptr[T any](v T) *T {
	return &v
}

func TestRecorderBounds(t *testing.T) {
	r := New(&config.Telemetry{
		Enabled:       true,
		MaxNetworks:   2,
		MaxEvents:     2,
		MaxUserAgents: 2,
		TopN:          10,
		RuntimeStats:  ptr(false),
	}, nil)
	if r == nil {
		t.Fatal("recorder is nil")
	}

	r.RecordIssued(testRequest("192.0.2.1", "bot/1"))
	r.RecordIssued(testRequest("198.51.100.1", "curl/8.0"))
	r.RecordIssued(testRequest("203.0.113.1", "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0"))

	snap := r.Snapshot()
	if snap.Totals.ChallengesIssued != 3 {
		t.Fatalf("wanted 3 issued, got %d", snap.Totals.ChallengesIssued)
	}
	if snap.Networks.Tracked != 2 || snap.Networks.Dropped != 1 {
		t.Fatalf("wanted 2 tracked / 1 dropped networks, got %d / %d", snap.Networks.Tracked, snap.Networks.Dropped)
	}
	if snap.UserAgents.Tracked != 2 || snap.UserAgents.Dropped != 1 {
		t.Fatalf("wanted 2 tracked / 1 dropped user agents, got %d / %d", snap.UserAgents.Tracked, snap.UserAgents.Dropped)
	}

	for _, id := range []string{"a", "b", "c"} {
		r.RecordChallengeLookup(testRequest("192.0.2.1", "bot/1"), id, store.ErrNotFound)
	}

	if got := len(r.Snapshot().Anomalies.Recent); got != 2 {
		t.Fatalf("wanted 2 recent anomalies, got %d", got)
	}
	if got := r.Snapshot().Anomalies.Overwritten; got != 1 {
		t.Fatalf("wanted 1 overwritten event, got %d", got)
	}
}

func TestRecorderCounters(t *testing.T) {
	r := New(testTelemetryConfig(), func(addr netip.Addr) (uint32, string, bool) {
		return 64500, "test", true
	})
	if r == nil {
		t.Fatal("recorder is nil")
	}

	req := testRequest("203.0.113.7", "curl/8.0")
	r.RecordIssued(req)
	r.RecordPassed(req, "fast", 2*time.Second)
	r.RecordFailed(req, "fast", "invalid_format")
	r.RecordExtensionFailure(req, "fast", "css-load")
	r.RecordChallengeLookup(req, "missing", store.ErrNotFound)
	r.RecordDoubleSpend(req, "spent")
	r.RecordRedirectReject(req, "invalid_redirect")
	r.RecordBinding(req, "challenge", true, false, true, false, "", false)

	snap := r.Snapshot()
	if snap.Totals.ChallengesIssued != 1 ||
		snap.Totals.Passes != 1 ||
		snap.Totals.Failures != 2 ||
		snap.Totals.NotFound != 1 ||
		snap.Totals.DoubleSpend != 1 ||
		snap.Totals.BindingUserAgentMismatch != 1 ||
		snap.Totals.BindingASNMismatch != 1 ||
		snap.Totals.InvalidFormat != 1 ||
		snap.Totals.ExtensionFailures != 1 ||
		snap.Totals.RedirectRejects != 1 {
		t.Fatalf("unexpected totals: %#v", snap.Totals)
	}

	if len(snap.SolveTimeBuckets) != 6 {
		t.Fatalf("wanted 6 solve time buckets, got %d", len(snap.SolveTimeBuckets))
	}
	if snap.SolveTimeBuckets[1].Count != 1 {
		t.Fatalf("wanted one solve in the 5s bucket, got %#v", snap.SolveTimeBuckets)
	}

	if len(snap.Networks.TopByFailures) != 1 {
		t.Fatalf("wanted one network, got %#v", snap.Networks.TopByFailures)
	}
	net := snap.Networks.TopByFailures[0]
	if net.Network != "203.0.113.0/24" || net.ASN != "AS64500" {
		t.Fatalf("unexpected network: %#v", net)
	}
	if net.Issued != 1 || net.Passed != 1 || net.Failed != 2 || net.BindingMismatch != 1 {
		t.Fatalf("unexpected network counters: %#v", net)
	}
	if net.PassRate != 1.0/3.0 {
		t.Fatalf("unexpected pass rate: %v", net.PassRate)
	}

	if len(snap.UserAgents.Top) != 1 {
		t.Fatalf("wanted one user agent, got %#v", snap.UserAgents.Top)
	}
	ua := snap.UserAgents.Top[0]
	if ua.Class != "cli" || ua.Count != 1 || ua.Passed != 1 || ua.Failed != 2 {
		t.Fatalf("unexpected user agent: %#v", ua)
	}
	if len(ua.Hash) != 16 {
		t.Fatalf("unexpected user agent hash length: %d", len(ua.Hash))
	}

	if len(snap.Anomalies.Recent) == 0 {
		t.Fatal("wanted anomalies")
	}
	if snap.Anomalies.Recent[0].Kind != "binding_mismatch" {
		t.Fatalf("newest anomaly should be binding_mismatch, got %#v", snap.Anomalies.Recent[0])
	}
}

func TestRecorderPrivacyAndASN(t *testing.T) {
	r := New(testTelemetryConfig(), func(addr netip.Addr) (uint32, string, bool) {
		return 64500, "test", true
	})
	req := testRequest("203.0.113.7", "curl/8.0")
	r.RecordIssued(req)
	r.RecordChallengeLookup(req, "challenge-id", store.ErrNotFound)

	data, err := json.Marshal(r.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)

	if strings.Contains(out, "203.0.113.7") {
		t.Fatal("snapshot leaked the raw client IP")
	}
	if strings.Contains(out, "curl/8.0") {
		t.Fatal("snapshot leaked the raw user agent")
	}
	if !strings.Contains(out, "203.0.113.0/24") {
		t.Fatal("snapshot is missing the network prefix")
	}
	if !strings.Contains(out, "AS64500") {
		t.Fatal("snapshot is missing the ASN")
	}
}

func TestRecorderDisabled(t *testing.T) {
	var r *Recorder
	if r.Enabled() {
		t.Fatal("nil recorder should be disabled")
	}
	// All recording methods must be nil-safe.
	r.RecordIssued(testRequest("192.0.2.1", "bot/1"))
	r.RecordPassed(testRequest("192.0.2.1", "bot/1"), "fast", time.Second)
	r.RecordFailed(testRequest("192.0.2.1", "bot/1"), "fast", "invalid_proof")
	r.RecordExtensionFailure(testRequest("192.0.2.1", "bot/1"), "fast", "css-load")
	r.RecordChallengeLookup(testRequest("192.0.2.1", "bot/1"), "id", store.ErrNotFound)
	r.RecordDoubleSpend(testRequest("192.0.2.1", "bot/1"), "id")
	r.RecordStoreError(testRequest("192.0.2.1", "bot/1"), "id")
	r.RecordRedirectReject(testRequest("192.0.2.1", "bot/1"), "invalid_redirect")
	r.RecordBinding(testRequest("192.0.2.1", "bot/1"), "id", true, true, false, false, "", false)

	if snap := r.Snapshot(); snap.Enabled {
		t.Fatal("nil recorder snapshot should be disabled")
	}
}

func TestHandler(t *testing.T) {
	r := New(testTelemetryConfig(), nil)
	r.RecordIssued(testRequest("192.0.2.1", "bot/1"))

	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/telemetry", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("wanted 200, got %d", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("wanted no-store, got %q", got)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("wanted application/json, got %q", got)
	}
	var snap Snapshot
	if err := json.NewDecoder(rec.Body).Decode(&snap); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if !snap.Enabled || snap.Totals.ChallengesIssued != 1 {
		t.Fatalf("unexpected snapshot: %#v", snap)
	}

	rec = httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/telemetry", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("wanted 405, got %d", rec.Code)
	}
	if got := rec.Header().Get("Allow"); got != http.MethodGet {
		t.Fatalf("wanted Allow GET, got %q", got)
	}

	var disabled *Recorder
	rec = httptest.NewRecorder()
	disabled.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/telemetry", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("wanted 404 for disabled recorder, got %d", rec.Code)
	}
}

func TestClassifyUserAgent(t *testing.T) {
	tests := map[string]string{
		"": "empty",
		"Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0": "browser",
		"curl/8.0.1": "cli",
		"Googlebot/2.1 (+http://www.google.com/bot.html)": "crawler",
		"Mozilla/5.0 HeadlessChrome/120.0.0.0":            "crawler",
		"SomeUnknownAgent":                                "other",
	}

	for ua, want := range tests {
		if got := ClassifyUserAgent(ua); got != want {
			t.Errorf("ClassifyUserAgent(%q) = %q, wanted %q", ua, got, want)
		}
	}
}

func TestRecorderConcurrent(t *testing.T) {
	r := New(testTelemetryConfig(), nil)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req := testRequest(fmt.Sprintf("192.0.2.%d", i+1), "bot/1")
			for j := 0; j < 50; j++ {
				r.RecordIssued(req)
				r.RecordPassed(req, "fast", time.Second)
				r.RecordFailed(req, "fast", "invalid_proof")
				_ = r.Snapshot()
			}
		}(i)
	}
	wg.Wait()

	snap := r.Snapshot()
	if snap.Totals.ChallengesIssued != 400 {
		t.Fatalf("wanted 400 issued, got %d", snap.Totals.ChallengesIssued)
	}
}
