package telemetry

import (
	"errors"
	"net/http"
	"net/netip"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/TecharoHQ/anubis/internal"
	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/store"
)

const maxNetworkUsers = 32

var solveTimeBounds = []time.Duration{
	time.Second,
	5 * time.Second,
	10 * time.Second,
	30 * time.Second,
	time.Minute,
}

// ASNLookup resolves an address to an autonomous system number.
type ASNLookup func(netip.Addr) (uint32, string, bool)

type totals struct {
	ChallengesIssued         uint64
	Passes                   uint64
	Failures                 uint64
	NotFound                 uint64
	DoubleSpend              uint64
	BindingUserAgentMismatch uint64
	BindingIPMismatch        uint64
	BindingASNMismatch       uint64
	BindingMetadataMissing   uint64
	InvalidFormat            uint64
	MissingField             uint64
	ExtensionFailures        uint64
	StoreErrors              uint64
	RedirectRejects          uint64
}

type networkStats struct {
	Users           map[string]struct{}
	ASN             string
	LastSeen        time.Time
	Issued          uint64
	Passed          uint64
	Failed          uint64
	NotFound        uint64
	DoubleSpend     uint64
	BindingMismatch uint64
	UsersCapped     bool
}

type uaStats struct {
	Class    string
	LastSeen time.Time
	Count    uint64
	Passed   uint64
	Failed   uint64
}

type Event struct {
	Time           time.Time `json:"time"`
	Kind           string    `json:"kind"`
	Reason         string    `json:"reason,omitempty"`
	Network        string    `json:"network,omitempty"`
	ASN            string    `json:"asn,omitempty"`
	UserAgentHash  string    `json:"userAgentHash,omitempty"`
	UserAgentClass string    `json:"userAgentClass,omitempty"`
	ChallengeHash  string    `json:"challengeHash,omitempty"`
	Enforced       bool      `json:"enforced,omitempty"`
}

type Recorder struct {
	mu      sync.Mutex
	cfg     *config.Telemetry
	asn     ASNLookup
	started time.Time
	enabled bool

	maxNetworks   int
	maxEvents     int
	maxUserAgents int

	totals  totals
	buckets [6]uint64

	networks map[netip.Prefix]*networkStats
	netRing  []netip.Prefix
	netHead  int

	uas    map[string]*uaStats
	uaRing []string
	uaHead int

	events        []Event
	evNext        int
	evCount       int
	evOverwritten uint64
	netDropped    uint64
	uaDropped     uint64
}

func New(cfg *config.Telemetry, asn ASNLookup) *Recorder {
	if cfg == nil || !cfg.Enabled {
		return nil
	}

	maxNetworks := clamp(cfg.GetMaxNetworks(), 1, config.TelemetryMaxNetworks)
	maxEvents := clamp(cfg.GetMaxEvents(), 1, config.TelemetryMaxEvents)
	maxUserAgents := clamp(cfg.GetMaxUserAgents(), 1, config.TelemetryMaxUserAgents)

	return &Recorder{
		cfg:           cfg,
		asn:           asn,
		started:       time.Now(),
		enabled:       true,
		maxNetworks:   maxNetworks,
		maxEvents:     maxEvents,
		maxUserAgents: maxUserAgents,
		networks:      make(map[netip.Prefix]*networkStats, maxNetworks),
		netRing:       make([]netip.Prefix, 0, maxNetworks),
		uas:           make(map[string]*uaStats, maxUserAgents),
		uaRing:        make([]string, 0, maxUserAgents),
		events:        make([]Event, maxEvents),
	}
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func (r *Recorder) Enabled() bool {
	return r != nil && r.enabled
}

type peerInfo struct {
	network netip.Prefix
	asn     string
	uaHash  string
	uaClass string
}

func (r *Recorder) peer(rq *http.Request) peerInfo {
	p := peerInfo{}
	if rq == nil {
		return p
	}

	ua := rq.Header.Get("User-Agent")
	p.uaHash = hashUserAgent(ua)
	p.uaClass = ClassifyUserAgent(ua)

	addr, err := netip.ParseAddr(rq.Header.Get("X-Real-IP"))
	if err != nil {
		return p
	}

	if prefix, ok := internal.ClampIP(addr); ok {
		p.network = prefix
	}

	if r.asn != nil {
		if asn, _, ok := r.asn(addr); ok {
			p.asn = "AS" + strconv.FormatUint(uint64(asn), 10)
		}
	}

	return p
}

func (r *Recorder) networkLocked(p peerInfo) *networkStats {
	if !p.network.IsValid() {
		return nil
	}

	now := time.Now()
	if st, ok := r.networks[p.network]; ok {
		st.LastSeen = now
		if st.ASN == "" {
			st.ASN = p.asn
		}
		return st
	}

	if len(r.netRing) >= r.maxNetworks {
		old := r.netRing[r.netHead]
		delete(r.networks, old)
		r.netRing[r.netHead] = p.network
		r.netHead = (r.netHead + 1) % len(r.netRing)
		r.netDropped++
	} else {
		r.netRing = append(r.netRing, p.network)
	}

	st := &networkStats{
		Users:    make(map[string]struct{}, 8),
		ASN:      p.asn,
		LastSeen: now,
	}
	r.networks[p.network] = st
	return st
}

func (r *Recorder) uaLocked(p peerInfo, count bool) *uaStats {
	now := time.Now()
	if st, ok := r.uas[p.uaHash]; ok {
		st.LastSeen = now
		if st.Class == "" {
			st.Class = p.uaClass
		}
		if count {
			st.Count++
		}
		return st
	}

	if len(r.uaRing) >= r.maxUserAgents {
		old := r.uaRing[r.uaHead]
		delete(r.uas, old)
		r.uaRing[r.uaHead] = p.uaHash
		r.uaHead = (r.uaHead + 1) % len(r.uaRing)
		r.uaDropped++
	} else {
		r.uaRing = append(r.uaRing, p.uaHash)
	}

	st := &uaStats{
		Class:    p.uaClass,
		LastSeen: now,
	}
	if count {
		st.Count = 1
	}
	r.uas[p.uaHash] = st
	return st
}

func (r *Recorder) addEventLocked(p peerInfo, kind, reason, challengeID string, enforced bool) {
	if len(r.events) == 0 {
		return
	}

	event := Event{
		Time:           time.Now(),
		Kind:           kind,
		Reason:         reason,
		ASN:            p.asn,
		UserAgentHash:  p.uaHash,
		UserAgentClass: p.uaClass,
		ChallengeHash:  hashChallengeID(challengeID),
		Enforced:       enforced,
	}
	if p.network.IsValid() {
		event.Network = p.network.String()
	}

	r.events[r.evNext] = event
	r.evNext = (r.evNext + 1) % len(r.events)
	if r.evCount < len(r.events) {
		r.evCount++
	} else {
		r.evOverwritten++
	}
}

func hashChallengeID(id string) string {
	if id == "" {
		return ""
	}
	sum := internal.SHA256sum(id)
	return sum[:16]
}

func (r *Recorder) RecordIssued(rq *http.Request) {
	if !r.Enabled() {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	p := r.peer(rq)
	r.totals.ChallengesIssued++

	if st := r.networkLocked(p); st != nil {
		st.Issued++
		if _, ok := st.Users[p.uaHash]; !ok {
			if len(st.Users) < maxNetworkUsers {
				st.Users[p.uaHash] = struct{}{}
			} else {
				st.UsersCapped = true
			}
		}
	}

	r.uaLocked(p, true)
}

func (r *Recorder) RecordPassed(rq *http.Request, _ string, solveTime time.Duration) {
	if !r.Enabled() {
		return
	}

	if solveTime < 0 {
		solveTime = 0
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	p := r.peer(rq)
	r.totals.Passes++
	r.observeSolveTimeLocked(solveTime)

	if st := r.networkLocked(p); st != nil {
		st.Passed++
	}
	r.uaLocked(p, false).Passed++
}

func (r *Recorder) RecordFailed(rq *http.Request, _ string, reason string) {
	if !r.Enabled() {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	p := r.peer(rq)
	r.totals.Failures++

	switch reason {
	case "invalid_format":
		r.totals.InvalidFormat++
	case "missing_field":
		r.totals.MissingField++
	}

	if st := r.networkLocked(p); st != nil {
		st.Failed++
	}
	r.uaLocked(p, false).Failed++
}

func (r *Recorder) RecordExtensionFailure(rq *http.Request, _ string, name string) {
	if !r.Enabled() {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	p := r.peer(rq)
	r.totals.Failures++
	r.totals.ExtensionFailures++

	if st := r.networkLocked(p); st != nil {
		st.Failed++
	}
	r.uaLocked(p, false).Failed++
	r.addEventLocked(p, "extension_failure", name, "", false)
}

func (r *Recorder) RecordChallengeLookup(rq *http.Request, challengeID string, err error) {
	if !r.Enabled() || err == nil {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	p := r.peer(rq)
	st := r.networkLocked(p)

	if errors.Is(err, store.ErrNotFound) {
		r.totals.NotFound++
		if st != nil {
			st.NotFound++
		}
		r.addEventLocked(p, "challenge_not_found", "not_found", challengeID, false)
		return
	}

	r.totals.StoreErrors++
	r.addEventLocked(p, "store_error", "challenge_lookup_failed", challengeID, false)
}

func (r *Recorder) RecordDoubleSpend(rq *http.Request, challengeID string) {
	if !r.Enabled() {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	p := r.peer(rq)
	r.totals.DoubleSpend++

	if st := r.networkLocked(p); st != nil {
		st.DoubleSpend++
	}
	r.addEventLocked(p, "double_spend", "double_spend", challengeID, false)
}

func (r *Recorder) RecordStoreError(rq *http.Request, challengeID string) {
	if !r.Enabled() {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	p := r.peer(rq)
	r.totals.StoreErrors++
	r.networkLocked(p)
	r.addEventLocked(p, "store_error", "store_write_failed", challengeID, false)
}

func (r *Recorder) RecordRedirectReject(rq *http.Request, reason string) {
	if !r.Enabled() {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	p := r.peer(rq)
	r.totals.RedirectRejects++
	r.networkLocked(p)
	r.addEventLocked(p, "redirect_reject", reason, "", false)
}

// RecordBinding records the result of a challenge binding check. Missing
// metadata is recorded but never enforced by the caller; mismatches are
// recorded with enforced set when the caller actually blocked the request.
func (r *Recorder) RecordBinding(rq *http.Request, challengeID string, uaMismatch, ipMismatch, asnMismatch, metadataMissing bool, skipReason string, enforced bool) {
	if !r.Enabled() {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	p := r.peer(rq)
	st := r.networkLocked(p)

	if metadataMissing {
		r.totals.BindingMetadataMissing++
		r.addEventLocked(p, "binding_skipped", skipReason, challengeID, enforced)
	}

	if uaMismatch {
		r.totals.BindingUserAgentMismatch++
	}

	if ipMismatch {
		r.totals.BindingIPMismatch++
	}

	if asnMismatch {
		r.totals.BindingASNMismatch++
	}

	if uaMismatch || ipMismatch || asnMismatch {
		if st != nil {
			st.BindingMismatch++
		}
		if uaMismatch {
			r.addEventLocked(p, "binding_mismatch", "binding_user_agent_mismatch", challengeID, enforced)
		}
		if ipMismatch {
			r.addEventLocked(p, "binding_mismatch", "binding_ip_mismatch", challengeID, enforced)
		}
		if asnMismatch {
			r.addEventLocked(p, "binding_mismatch", "binding_asn_mismatch", challengeID, enforced)
		}
	}
}

func (r *Recorder) observeSolveTimeLocked(d time.Duration) {
	for i, bound := range solveTimeBounds {
		if d <= bound {
			r.buckets[i]++
			return
		}
	}
	r.buckets[len(r.buckets)-1]++
}

type SolveTimeBucket struct {
	LeSeconds *float64 `json:"leSeconds"`
	Count     uint64   `json:"count"`
}

type Totals struct {
	ChallengesIssued         uint64 `json:"challengesIssued"`
	Passes                   uint64 `json:"passes"`
	Failures                 uint64 `json:"failures"`
	NotFound                 uint64 `json:"notFound"`
	DoubleSpend              uint64 `json:"doubleSpend"`
	BindingUserAgentMismatch uint64 `json:"bindingUserAgentMismatch"`
	BindingIPMismatch        uint64 `json:"bindingIPMismatch"`
	BindingASNMismatch       uint64 `json:"bindingASNMismatch"`
	BindingMetadataMissing   uint64 `json:"bindingMetadataMissing"`
	InvalidFormat            uint64 `json:"invalidFormat"`
	MissingField             uint64 `json:"missingField"`
	ExtensionFailures        uint64 `json:"extensionFailures"`
	StoreErrors              uint64 `json:"storeErrors"`
	RedirectRejects          uint64 `json:"redirectRejects"`
}

type NetworkStat struct {
	Network            string    `json:"network"`
	ASN                string    `json:"asn,omitempty"`
	LastSeen           time.Time `json:"lastSeen"`
	Issued             uint64    `json:"issued"`
	Passed             uint64    `json:"passed"`
	Failed             uint64    `json:"failed"`
	NotFound           uint64    `json:"notFound"`
	DoubleSpend        uint64    `json:"doubleSpend"`
	BindingMismatch    uint64    `json:"bindingMismatch"`
	PassRate           float64   `json:"passRate"`
	DistinctUserAgents int       `json:"distinctUserAgents"`
	UserAgentsCapped   bool      `json:"userAgentsCapped"`
}

type NetworkSnapshot struct {
	TopByFailures           []NetworkStat `json:"topByFailures"`
	TopByUserAgentDiversity []string      `json:"topByUserAgentDiversity"`
	TopByNotFound           []string      `json:"topByNotFound"`
	Tracked                 int           `json:"tracked"`
	Dropped                 uint64        `json:"dropped"`
}

type UserAgentStat struct {
	Hash     string    `json:"hash"`
	Class    string    `json:"class"`
	LastSeen time.Time `json:"lastSeen"`
	Count    uint64    `json:"count"`
	Passed   uint64    `json:"passed"`
	Failed   uint64    `json:"failed"`
}

type UserAgentSnapshot struct {
	Top     []UserAgentStat `json:"top"`
	Tracked int             `json:"tracked"`
	Dropped uint64          `json:"dropped"`
}

type AnomalySnapshot struct {
	Recent      []Event `json:"recent"`
	Overwritten uint64  `json:"overwritten"`
}

type RuntimeStats struct {
	Goroutines     int    `json:"goroutines"`
	HeapAllocBytes uint64 `json:"heapAllocBytes"`
	HeapSysBytes   uint64 `json:"heapSysBytes"`
	NumGC          uint32 `json:"numGC"`
}

type Snapshot struct {
	GeneratedAt      time.Time         `json:"generatedAt"`
	SolveTimeBuckets []SolveTimeBucket `json:"solveTimeBuckets"`
	Runtime          *RuntimeStats     `json:"runtime,omitempty"`
	Totals           Totals            `json:"totals"`
	Networks         NetworkSnapshot   `json:"networks"`
	UserAgents       UserAgentSnapshot `json:"userAgents"`
	Anomalies        AnomalySnapshot   `json:"anomalies"`
	UptimeSeconds    float64           `json:"uptimeSeconds"`
	Enabled          bool              `json:"enabled"`
}

func (r *Recorder) Snapshot() Snapshot {
	now := time.Now()
	if !r.Enabled() {
		return Snapshot{
			Enabled:     false,
			GeneratedAt: now,
		}
	}

	r.mu.Lock()

	snap := Snapshot{
		Enabled:          true,
		GeneratedAt:      now,
		UptimeSeconds:    now.Sub(r.started).Seconds(),
		Totals:           Totals(r.totals),
		SolveTimeBuckets: r.solveTimeBucketsLocked(),
		Networks: NetworkSnapshot{
			Tracked: len(r.networks),
			Dropped: r.netDropped,
		},
		UserAgents: UserAgentSnapshot{
			Tracked: len(r.uas),
			Dropped: r.uaDropped,
		},
		Anomalies: AnomalySnapshot{
			Overwritten: r.evOverwritten,
		},
	}

	nets := make([]NetworkStat, 0, len(r.networks))
	for prefix, st := range r.networks {
		stat := NetworkStat{
			Network:            prefix.String(),
			ASN:                st.ASN,
			LastSeen:           st.LastSeen,
			Issued:             st.Issued,
			Passed:             st.Passed,
			Failed:             st.Failed,
			NotFound:           st.NotFound,
			DoubleSpend:        st.DoubleSpend,
			BindingMismatch:    st.BindingMismatch,
			DistinctUserAgents: len(st.Users),
			UserAgentsCapped:   st.UsersCapped,
		}
		if st.Passed+st.Failed > 0 {
			stat.PassRate = float64(st.Passed) / float64(st.Passed+st.Failed)
		}
		nets = append(nets, stat)
	}

	uas := make([]UserAgentStat, 0, len(r.uas))
	for hash, st := range r.uas {
		uas = append(uas, UserAgentStat{
			Hash:     hash,
			Class:    st.Class,
			LastSeen: st.LastSeen,
			Count:    st.Count,
			Passed:   st.Passed,
			Failed:   st.Failed,
		})
	}

	events := r.eventsLocked()
	runtimeStats := r.cfg.GetRuntimeStats()

	r.mu.Unlock()

	topN := r.cfg.GetTopN()

	failures := append([]NetworkStat(nil), nets...)
	sort.Slice(failures, func(i, j int) bool {
		if failures[i].Failed != failures[j].Failed {
			return failures[i].Failed > failures[j].Failed
		}
		return failures[i].Network < failures[j].Network
	})
	if len(failures) > topN {
		failures = failures[:topN]
	}
	snap.Networks.TopByFailures = failures

	diversity := append([]NetworkStat(nil), nets...)
	sort.Slice(diversity, func(i, j int) bool {
		if diversity[i].DistinctUserAgents != diversity[j].DistinctUserAgents {
			return diversity[i].DistinctUserAgents > diversity[j].DistinctUserAgents
		}
		return diversity[i].Network < diversity[j].Network
	})
	if len(diversity) > topN {
		diversity = diversity[:topN]
	}
	for _, stat := range diversity {
		snap.Networks.TopByUserAgentDiversity = append(snap.Networks.TopByUserAgentDiversity, stat.Network)
	}

	notFound := append([]NetworkStat(nil), nets...)
	sort.Slice(notFound, func(i, j int) bool {
		if notFound[i].NotFound != notFound[j].NotFound {
			return notFound[i].NotFound > notFound[j].NotFound
		}
		return notFound[i].Network < notFound[j].Network
	})
	if len(notFound) > topN {
		notFound = notFound[:topN]
	}
	for _, stat := range notFound {
		snap.Networks.TopByNotFound = append(snap.Networks.TopByNotFound, stat.Network)
	}

	sort.Slice(uas, func(i, j int) bool {
		if uas[i].Count != uas[j].Count {
			return uas[i].Count > uas[j].Count
		}
		return uas[i].Hash < uas[j].Hash
	})
	if len(uas) > topN {
		uas = uas[:topN]
	}
	snap.UserAgents.Top = uas
	snap.Anomalies.Recent = events

	if runtimeStats {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		snap.Runtime = &RuntimeStats{
			Goroutines:     runtime.NumGoroutine(),
			HeapAllocBytes: ms.HeapAlloc,
			HeapSysBytes:   ms.HeapSys,
			NumGC:          ms.NumGC,
		}
	}

	return snap
}

func (r *Recorder) solveTimeBucketsLocked() []SolveTimeBucket {
	out := make([]SolveTimeBucket, 0, len(r.buckets))
	for i, bound := range solveTimeBounds {
		seconds := bound.Seconds()
		out = append(out, SolveTimeBucket{
			LeSeconds: &seconds,
			Count:     r.buckets[i],
		})
	}
	out = append(out, SolveTimeBucket{
		LeSeconds: nil,
		Count:     r.buckets[len(r.buckets)-1],
	})
	return out
}

func (r *Recorder) eventsLocked() []Event {
	if r.evCount == 0 {
		return []Event{}
	}

	out := make([]Event, 0, r.evCount)
	oldest := 0
	if r.evCount == len(r.events) {
		oldest = r.evNext
	}
	for i := 0; i < r.evCount; i++ {
		out = append(out, r.events[(oldest+i)%len(r.events)])
	}

	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}
