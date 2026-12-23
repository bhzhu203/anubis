package interactive

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TecharoHQ/anubis/lib/challenge"
	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/policy"
)

func testSeed() []byte {
	return []byte("interactive-test-seed-0123456789")
}

func testRule(mode string, difficulty int) *policy.Bot {
	return &policy.Bot{
		Challenge: &config.ChallengeRules{
			Algorithm:  mode,
			Difficulty: difficulty,
		},
	}
}

func validateWithRule(t *testing.T, rule *policy.Bot, seed []byte, values url.Values, issuedAt time.Time) error {
	t.Helper()
	if values == nil {
		values = url.Values{}
	}
	mode := rule.Challenge.Algorithm
	r := httptest.NewRequest("GET", "/.within.website/x/cmd/anubis/api/pass-challenge?"+values.Encode(), nil)
	in := &challenge.ValidateInput{
		Rule: rule,
		Challenge: &challenge.Challenge{
			ID:         "test-challenge-id",
			Method:     mode,
			RandomData: hex.EncodeToString(seed),
			IssuedAt:   issuedAt,
		},
	}
	return (&impl{mode: mode}).Validate(r, slog.With(), in)
}

func validateWithForm(t *testing.T, mode string, difficulty int, seed []byte, values url.Values, issuedAt time.Time) error {
	t.Helper()
	return validateWithRule(t, testRule(mode, difficulty), seed, values, issuedAt)
}

func intPtr(v int) *int {
	return &v
}

func encodeTrajectoryTest(t *testing.T, samples []trajectorySample) string {
	t.Helper()
	data := make([]byte, 1+len(samples)*6)
	data[0] = 1
	for idx, sample := range samples {
		off := 1 + idx*6
		binary.LittleEndian.PutUint16(data[off:off+2], uint16(sample.X))
		binary.LittleEndian.PutUint16(data[off+2:off+4], uint16(sample.Y))
		binary.LittleEndian.PutUint16(data[off+4:off+6], uint16(sample.T))
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

func slidePathSamples(path []slidePoint, durationMS int) []trajectorySample {
	samples := make([]trajectorySample, len(path))
	for idx, point := range path {
		t := 0
		if len(path) > 1 {
			t = durationMS * idx / (len(path) - 1)
		}
		samples[idx] = trajectorySample{X: point.X, Y: point.Y, T: t}
	}
	return samples
}

func TestDeterministicDerivation(t *testing.T) {
	seed := testSeed()

	token := clickToken(seed)
	if token == "" || len(token) != 32 {
		t.Fatalf("unexpected click token %q", token)
	}
	again := clickToken(append([]byte(nil), seed...))
	if token != again {
		t.Fatal("click token is not deterministic")
	}

	if got := staticTargets(seed, 4); len(got) != 4 {
		t.Fatalf("expected 4 static targets, got %v", got)
	}
	if got := dynamicTargets(seed, 4); len(got) != 4 {
		t.Fatalf("expected 4 dynamic targets, got %v", got)
	}
	if got := staticTargets(seed, 0); len(got) != 1 {
		t.Fatalf("expected minimum 1 target, got %v", got)
	}
	if got := staticTargets(seed, 64); len(got) != maxGridTargets {
		t.Fatalf("expected target cap %d, got %d", maxGridTargets, len(got))
	}
	if got := longPressDuration(seed, 4); got < 1000 || got > 5000 {
		t.Fatalf("unexpected long press duration: %d", got)
	}

	path := slidePath(seed, 4)
	againPath := slidePath(append([]byte(nil), seed...), 4)
	if !slices.Equal(path, againPath) {
		t.Fatal("slide path is not deterministic")
	}
	if len(path) != slidePathSegments+1 {
		t.Fatalf("unexpected slide path length: %d", len(path))
	}
	for _, point := range path {
		if point.X < 0 || point.X > slideViewWidth || point.Y < 0 || point.Y > slideViewHeight {
			t.Fatalf("slide path point out of bounds: %+v", point)
		}
	}
	mid := path[len(path)/2]
	chordDX := float64(path[len(path)-1].X - path[0].X)
	chordDY := float64(path[len(path)-1].Y - path[0].Y)
	chordLen := math.Hypot(chordDX, chordDY)
	deviation := math.Abs(chordDY*float64(mid.X-path[0].X)-chordDX*float64(mid.Y-path[0].Y)) / chordLen
	if deviation <= slideCorridorRadius {
		t.Fatalf("slide path deviation %.2f should exceed corridor radius %.2f", deviation, slideCorridorRadius)
	}

	dynamicPath := slideDynamicPath(seed, 4)
	againDynamicPath := slideDynamicPath(append([]byte(nil), seed...), 4)
	if !slices.Equal(dynamicPath, againDynamicPath) {
		t.Fatal("slide-dynamic path is not deterministic")
	}
	if slices.Equal(path, dynamicPath) {
		t.Fatal("slide-dynamic path should be distinct from slide path")
	}
	if len(dynamicPath) != slidePathSegments+1 {
		t.Fatalf("unexpected slide-dynamic path length: %d", len(dynamicPath))
	}
	for _, point := range dynamicPath {
		if point.X < 0 || point.X > slideViewWidth || point.Y < 0 || point.Y > slideViewHeight {
			t.Fatalf("slide-dynamic path point out of bounds: %+v", point)
		}
	}
}

func TestValidateClick(t *testing.T) {
	seed := testSeed()
	token := clickToken(seed)
	old := time.Now().Add(-time.Minute)

	tests := []struct {
		name     string
		values   url.Values
		issuedAt time.Time
		wantErr  bool
	}{
		{name: "valid", values: url.Values{"response": {token}}, issuedAt: old},
		{name: "missing response", values: url.Values{}, issuedAt: old, wantErr: true},
		{name: "wrong response", values: url.Values{"response": {"wrong"}}, issuedAt: old, wantErr: true},
		{name: "too fast", values: url.Values{"response": {token}}, issuedAt: time.Now(), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateWithForm(t, modeClick, 4, seed, tt.values, tt.issuedAt)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidateGrid(t *testing.T) {
	seed := testSeed()
	targets := staticTargets(seed, 4)
	old := time.Now().Add(-time.Minute)

	parts := make([]string, len(targets))
	for i, v := range targets {
		parts[i] = fmt.Sprintf("%d", v)
	}
	valid := strings.Join(parts, ",")
	reversed := make([]string, len(targets))
	for i := range targets {
		reversed[i] = fmt.Sprintf("%d", targets[len(targets)-1-i])
	}
	wrong := "0,1,2,3"
	if valid == wrong {
		wrong = "4,5,6,7"
	}

	tests := []struct {
		name     string
		values   url.Values
		issuedAt time.Time
		wantErr  bool
	}{
		{name: "valid", values: url.Values{"response": {valid}}, issuedAt: old},
		{name: "valid any order", values: url.Values{"response": {strings.Join(reversed, ",")}}, issuedAt: old},
		{name: "missing", values: url.Values{}, issuedAt: old, wantErr: true},
		{name: "wrong set", values: url.Values{"response": {wrong}}, issuedAt: old, wantErr: true},
		{name: "extra cell", values: url.Values{"response": {valid + ",8"}}, issuedAt: old, wantErr: true},
		{name: "duplicate", values: url.Values{"response": {fmt.Sprintf("%d,%d", targets[0], targets[0])}}, issuedAt: old, wantErr: true},
		{name: "out of range", values: url.Values{"response": {"9"}}, issuedAt: old, wantErr: true},
		{name: "malformed", values: url.Values{"response": {"abc"}}, issuedAt: old, wantErr: true},
		{name: "too fast", values: url.Values{"response": {valid}}, issuedAt: time.Now(), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateWithForm(t, modeGrid, 4, seed, tt.values, tt.issuedAt)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidateGridDynamic(t *testing.T) {
	seed := testSeed()
	sequence := dynamicTargets(seed, 4)
	old := time.Now().Add(-time.Minute)

	parts := make([]string, len(sequence))
	for i, v := range sequence {
		parts[i] = fmt.Sprintf("%d", v)
	}
	valid := strings.Join(parts, ",")
	reversed := make([]string, len(sequence))
	wrongSet := make([]string, len(sequence))
	for i := range sequence {
		reversed[i] = fmt.Sprintf("%d", sequence[len(sequence)-1-i])
		wrongSet[i] = fmt.Sprintf("%d", sequence[i])
	}
	wrongSet[0] = fmt.Sprintf("%d", (sequence[0]+1)%(gridSize*gridSize))

	tests := []struct {
		name     string
		values   url.Values
		issuedAt time.Time
		wantErr  bool
	}{
		{name: "valid", values: url.Values{"response": {valid}}, issuedAt: old},
		{name: "wrong order", values: url.Values{"response": {strings.Join(reversed, ",")}}, issuedAt: old, wantErr: true},
		{name: "wrong set", values: url.Values{"response": {strings.Join(wrongSet, ",")}}, issuedAt: old, wantErr: true},
		{name: "missing", values: url.Values{}, issuedAt: old, wantErr: true},
		{name: "too fast", values: url.Values{"response": {valid}}, issuedAt: time.Now(), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateWithForm(t, modeGridDynamic, 4, seed, tt.values, tt.issuedAt)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidateLongPress(t *testing.T) {
	seed := testSeed()
	want := longPressDuration(seed, 4)
	old := time.Now().Add(-time.Minute)

	tests := []struct {
		name     string
		values   url.Values
		issuedAt time.Time
		wantErr  bool
	}{
		{name: "valid", values: url.Values{"duration": {fmt.Sprintf("%d", want)}}, issuedAt: old},
		{name: "within tolerance", values: url.Values{"duration": {fmt.Sprintf("%d", want+200)}}, issuedAt: old},
		{name: "missing", values: url.Values{}, issuedAt: old, wantErr: true},
		{name: "malformed", values: url.Values{"duration": {"abc"}}, issuedAt: old, wantErr: true},
		{name: "negative", values: url.Values{"duration": {"-1"}}, issuedAt: old, wantErr: true},
		{name: "too short held", values: url.Values{"duration": {fmt.Sprintf("%d", want-1000)}}, issuedAt: old, wantErr: true},
		{name: "too fast", values: url.Values{"duration": {fmt.Sprintf("%d", want)}}, issuedAt: time.Now(), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateWithForm(t, modeLongPress, 4, seed, tt.values, tt.issuedAt)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidateSlide(t *testing.T) {
	seed := testSeed()
	const difficulty = 4
	old := time.Now().Add(-time.Minute)
	path := slidePath(seed, difficulty)
	validSamples := slidePathSamples(path, 900)

	clone := func() []trajectorySample {
		return append([]trajectorySample(nil), validSamples...)
	}
	slideValues := func(samples []trajectorySample) url.Values {
		return url.Values{"trajectory": {encodeTrajectoryTest(t, samples)}}
	}

	badStart := clone()
	badStart[0].X = slideViewWidth / 2
	badStart[0].Y = slideViewHeight / 2

	badEnd := clone()
	badEnd[len(badEnd)-1].X = slideViewWidth / 2
	badEnd[len(badEnd)-1].Y = slideViewHeight / 2

	offPath := clone()
	mid := len(offPath) / 2
	if offPath[mid].Y > slideViewHeight/2 {
		offPath[mid].Y -= 100
	} else {
		offPath[mid].Y += 100
	}

	reversed := clone()
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i].X, reversed[j].X = reversed[j].X, reversed[i].X
		reversed[i].Y, reversed[j].Y = reversed[j].Y, reversed[i].Y
	}
	for idx := range reversed {
		reversed[idx].T = validSamples[idx].T
	}

	nonMonotonic := clone()
	nonMonotonic[10].T = 0

	tooMany := make([]trajectorySample, slideMaxSamples+1)
	for idx := range tooMany {
		tooMany[idx] = trajectorySample{X: path[0].X, Y: path[0].Y, T: idx}
	}

	straight := make([]trajectorySample, 40)
	for idx := range straight {
		ratio := float64(idx) / float64(len(straight)-1)
		straight[idx] = trajectorySample{
			X: int(math.Round(float64(path[0].X) + float64(path[len(path)-1].X-path[0].X)*ratio)),
			Y: int(math.Round(float64(path[0].Y) + float64(path[len(path)-1].Y-path[0].Y)*ratio)),
			T: int(math.Round(900 * ratio)),
		}
	}

	tests := []struct {
		name     string
		values   url.Values
		issuedAt time.Time
		wantErr  bool
	}{
		{name: "valid", values: slideValues(validSamples), issuedAt: old},
		{name: "missing", values: url.Values{}, issuedAt: old, wantErr: true},
		{name: "malformed", values: url.Values{"trajectory": {"not-base64!"}}, issuedAt: old, wantErr: true},
		{name: "wrong version", values: url.Values{"trajectory": {base64.RawURLEncoding.EncodeToString([]byte{9, 1, 2, 3})}}, issuedAt: old, wantErr: true},
		{name: "too few samples", values: slideValues(validSamples[:slideMinSamples-1]), issuedAt: old, wantErr: true},
		{name: "too many samples", values: slideValues(tooMany), issuedAt: old, wantErr: true},
		{name: "too fast trajectory", values: slideValues(slidePathSamples(path, 100)), issuedAt: old, wantErr: true},
		{name: "too fast challenge", values: slideValues(validSamples), issuedAt: time.Now(), wantErr: true},
		{name: "bad start", values: slideValues(badStart), issuedAt: old, wantErr: true},
		{name: "bad end", values: slideValues(badEnd), issuedAt: old, wantErr: true},
		{name: "off path", values: slideValues(offPath), issuedAt: old, wantErr: true},
		{name: "straight line shortcut", values: slideValues(straight), issuedAt: old, wantErr: true},
		{name: "reversed path", values: slideValues(reversed), issuedAt: old, wantErr: true},
		{name: "non-monotonic timestamps", values: slideValues(nonMonotonic), issuedAt: old, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateWithForm(t, modeSlide, difficulty, seed, tt.values, tt.issuedAt)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidateSlideDynamic(t *testing.T) {
	seed := testSeed()
	const difficulty = 4
	recent := time.Now().Add(-2 * time.Second)
	old := time.Now().Add(-time.Minute)
	path := slideDynamicPath(seed, difficulty)
	validSamples := slidePathSamples(path, 900)
	slideValues := func(samples []trajectorySample) url.Values {
		return url.Values{"trajectory": {encodeTrajectoryTest(t, samples)}}
	}

	tooLongDuration := slidePathSamples(path, slideDynamicDefaultCountdownMS+slideDynamicDurationToleranceMS+100)

	tests := []struct {
		name     string
		values   url.Values
		issuedAt time.Time
		wantErr  bool
	}{
		{name: "valid", values: slideValues(validSamples), issuedAt: recent},
		{name: "too fast challenge", values: slideValues(validSamples), issuedAt: time.Now(), wantErr: true},
		{name: "expired challenge", values: slideValues(validSamples), issuedAt: old, wantErr: true},
		{name: "trajectory exceeds countdown", values: slideValues(tooLongDuration), issuedAt: recent, wantErr: true},
		{name: "uses slide path instead", values: slideValues(slidePathSamples(slidePath(seed, difficulty), 900)), issuedAt: recent, wantErr: true},
		{name: "missing", values: url.Values{}, issuedAt: recent, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateWithForm(t, modeSlideDynamic, difficulty, seed, tt.values, tt.issuedAt)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidateSlideDynamicConfiguredCountdown(t *testing.T) {
	seed := testSeed()
	const difficulty = 4
	path := slideDynamicPath(seed, difficulty)
	recent := time.Now().Add(-2 * time.Second)
	sixSeconds := url.Values{"trajectory": {encodeTrajectoryTest(t, slidePathSamples(path, 6000))}}
	fourSeconds := url.Values{"trajectory": {encodeTrajectoryTest(t, slidePathSamples(path, 4000))}}

	rule := func(seconds *int) *policy.Bot {
		r := testRule(modeSlideDynamic, difficulty)
		r.Challenge.CountdownSeconds = seconds
		return r
	}

	tests := []struct {
		name     string
		seconds  *int
		values   url.Values
		issuedAt time.Time
		wantErr  bool
	}{
		{name: "default 10s allows 6s trajectory", seconds: nil, values: sixSeconds, issuedAt: recent},
		{name: "configured 5s rejects 6s trajectory", seconds: intPtr(5), values: sixSeconds, issuedAt: recent, wantErr: true},
		{name: "configured 5s allows 4s trajectory", seconds: intPtr(5), values: fourSeconds, issuedAt: recent},
		{name: "configured 7s rejects expired challenge", seconds: intPtr(7), values: fourSeconds, issuedAt: time.Now().Add(-30 * time.Second), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateWithRule(t, rule(tt.seconds), seed, tt.values, tt.issuedAt)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidateSlideMissingTrajectory(t *testing.T) {
	err := validateWithForm(t, modeSlide, 4, testSeed(), url.Values{}, time.Now().Add(-time.Minute))
	if !errors.Is(err, challenge.ErrMissingField) {
		t.Fatalf("expected ErrMissingField, got %v", err)
	}
}

func TestValidateErrorsAreChallengeErrors(t *testing.T) {
	seed := testSeed()
	err := validateWithForm(t, modeClick, 4, seed, url.Values{}, time.Now().Add(-time.Minute))
	if !errors.Is(err, challenge.ErrMissingField) {
		t.Fatalf("expected ErrMissingField, got %v", err)
	}
	if _, ok := err.(*challenge.Error); !ok {
		t.Fatalf("expected *challenge.Error, got %T", err)
	}
}

func TestIssueRendersPage(t *testing.T) {
	seed := testSeed()
	for _, mode := range []string{modeClick, modeGrid, modeGridDynamic, modeLongPress, modeSlide, modeSlideDynamic} {
		t.Run(mode, func(t *testing.T) {
			r := httptest.NewRequest("GET", "https://example.com/private", nil)
			r.Header.Set("Accept-Language", "zh-CN,en;q=0.8")
			in := &challenge.IssueInput{
				Rule: testRule(mode, 4),
				Challenge: &challenge.Challenge{
					ID:         "test-challenge-id",
					Method:     mode,
					RandomData: hex.EncodeToString(seed),
					IssuedAt:   time.Now(),
				},
			}

			component, err := (&impl{mode: mode}).Issue(httptest.NewRecorder(), r, slog.With(), in)
			if err != nil {
				t.Fatalf("Issue() error = %v", err)
			}
			var sb strings.Builder
			if err := component.Render(context.Background(), &sb); err != nil {
				t.Fatalf("Render() error = %v", err)
			}
			out := sb.String()
			for _, marker := range []string{
				`id="anubis_interactive"`,
				`id="interactive-stage"`,
				`id="interactive-status"`,
				`"mode":"` + mode + `"`,
				`"click_instruction"`,
			} {
				if !strings.Contains(out, marker) {
					t.Errorf("rendered page does not contain %q", marker)
				}
			}
			if strings.Contains(out, `id="anubis-main"`) {
				t.Errorf("interactive page should not depend on main.mjs")
			}
			if strings.Contains(out, "<img") || strings.Contains(out, "pensive.webp") {
				t.Errorf("interactive page should not render the mascot animation image")
			}
			if mode == modeGridDynamic && !strings.Contains(out, `"countdownMs":6000`) {
				t.Errorf("grid-dynamic page should use a 6000ms countdown")
			}
			if mode == modeSlide {
				if !strings.Contains(out, `"viewWidth":320`) || !strings.Contains(out, `"path":[`) {
					t.Errorf("slide page should include the deterministic path config")
				}
				if strings.Contains(out, `"countdownMs"`) {
					t.Errorf("plain slide page should not include a countdown")
				}
			}
			if mode == modeSlideDynamic {
				if !strings.Contains(out, `"viewWidth":320`) || !strings.Contains(out, `"path":[`) {
					t.Errorf("slide-dynamic page should include the deterministic path config")
				}
				if !strings.Contains(out, `"countdownMs":10000`) {
					t.Errorf("slide-dynamic page should use a 10000ms default countdown")
				}
			}
		})
	}
}

func TestIssueRendersConfiguredCountdown(t *testing.T) {
	seed := testSeed()
	tests := []struct {
		name    string
		mode    string
		seconds *int
		want    string
	}{
		{name: "grid-dynamic default", mode: modeGridDynamic, want: `"countdownMs":6000`},
		{name: "grid-dynamic configured", mode: modeGridDynamic, seconds: intPtr(8), want: `"countdownMs":8000`},
		{name: "slide-dynamic default", mode: modeSlideDynamic, want: `"countdownMs":10000`},
		{name: "slide-dynamic configured", mode: modeSlideDynamic, seconds: intPtr(15), want: `"countdownMs":15000`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := testRule(tt.mode, 4)
			rule.Challenge.CountdownSeconds = tt.seconds
			r := httptest.NewRequest("GET", "https://example.com/private", nil)
			in := &challenge.IssueInput{
				Rule: rule,
				Challenge: &challenge.Challenge{
					ID:         "test-challenge-id",
					Method:     tt.mode,
					RandomData: hex.EncodeToString(seed),
					IssuedAt:   time.Now(),
				},
			}
			component, err := (&impl{mode: tt.mode}).Issue(httptest.NewRecorder(), r, slog.With(), in)
			if err != nil {
				t.Fatalf("Issue() error = %v", err)
			}
			var sb strings.Builder
			if err := component.Render(context.Background(), &sb); err != nil {
				t.Fatalf("Render() error = %v", err)
			}
			if !strings.Contains(sb.String(), tt.want) {
				t.Errorf("rendered page does not contain %q", tt.want)
			}
		})
	}
}

func TestRandomModeCandidates(t *testing.T) {
	tests := []struct {
		name       string
		configured []string
		want       []string
	}{
		{name: "default includes all interactive modes", configured: nil, want: randomInteractiveModes},
		{name: "empty list uses defaults", configured: []string{}, want: randomInteractiveModes},
		{name: "configured subset preserved", configured: []string{modeSlide, modeClick}, want: []string{modeSlide, modeClick}},
		{name: "single mode", configured: []string{modeGridDynamic}, want: []string{modeGridDynamic}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := randomModeCandidates(tt.configured)
			if !slices.Equal(got, tt.want) {
				t.Fatalf("randomModeCandidates(%v) = %v, want %v", tt.configured, got, tt.want)
			}
		})
	}
}

func TestRandomInteractiveModeDeterministic(t *testing.T) {
	configured := []string{modeClick, modeGrid, modeLongPress}
	seed := testSeed()

	first := randomInteractiveMode(seed, configured)
	again := randomInteractiveMode(append([]byte(nil), seed...), configured)
	if first != again {
		t.Fatalf("random selection is not deterministic: %q != %q", first, again)
	}
	if !slices.Contains(configured, first) {
		t.Fatalf("selected mode %q is not in configured set %v", first, configured)
	}

	counts := make(map[string]int, len(configured))
	for i := 0; i < 64; i++ {
		selected := randomInteractiveMode([]byte(fmt.Sprintf("seed-%d", i)), configured)
		if !slices.Contains(configured, selected) {
			t.Fatalf("seed %d selected unconfigured mode %q", i, selected)
		}
		counts[selected]++
	}
	for _, mode := range configured {
		if counts[mode] == 0 {
			t.Errorf("mode %q was never selected across test seeds", mode)
		}
	}
}

func TestIssueRandomMode(t *testing.T) {
	seed := testSeed()
	tests := []struct {
		name            string
		modes           []string
		seconds         *int
		wantMode        string
		wantCountdownMS string
		wantNotRendered string
	}{
		{
			name:     "default all modes",
			wantMode: randomInteractiveMode(seed, nil),
		},
		{name: "configured click", modes: []string{modeClick}, wantMode: modeClick},
		{name: "configured grid", modes: []string{modeGrid}, wantMode: modeGrid},
		{name: "configured grid-dynamic default countdown", modes: []string{modeGridDynamic}, wantMode: modeGridDynamic, wantCountdownMS: `"countdownMs":6000`},
		{name: "configured grid-dynamic custom countdown", modes: []string{modeGridDynamic}, seconds: intPtr(8), wantMode: modeGridDynamic, wantCountdownMS: `"countdownMs":8000`},
		{name: "configured long-press", modes: []string{modeLongPress}, wantMode: modeLongPress},
		{name: "configured slide", modes: []string{modeSlide}, wantMode: modeSlide, wantNotRendered: `"countdownMs"`},
		{name: "configured slide-dynamic default countdown", modes: []string{modeSlideDynamic}, wantMode: modeSlideDynamic, wantCountdownMS: `"countdownMs":10000`},
		{name: "configured slide-dynamic custom countdown", modes: []string{modeSlideDynamic}, seconds: intPtr(12), wantMode: modeSlideDynamic, wantCountdownMS: `"countdownMs":12000`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := testRule(modeRandom, 4)
			rule.Challenge.RandomModes = tt.modes
			rule.Challenge.CountdownSeconds = tt.seconds
			r := httptest.NewRequest("GET", "https://example.com/private", nil)
			in := &challenge.IssueInput{
				Rule: rule,
				Challenge: &challenge.Challenge{
					ID:         "test-challenge-id",
					Method:     modeRandom,
					RandomData: hex.EncodeToString(seed),
					IssuedAt:   time.Now(),
				},
			}

			component, err := (&impl{mode: modeRandom}).Issue(httptest.NewRecorder(), r, slog.With(), in)
			if err != nil {
				t.Fatalf("Issue() error = %v", err)
			}
			var sb strings.Builder
			if err := component.Render(context.Background(), &sb); err != nil {
				t.Fatalf("Render() error = %v", err)
			}
			out := sb.String()
			for _, marker := range []string{
				`"mode":"` + tt.wantMode + `"`,
				`"randomizeOnFailure":true`,
			} {
				if !strings.Contains(out, marker) {
					t.Errorf("rendered page does not contain %q", marker)
				}
			}
			if strings.Contains(out, `"mode":"random"`) {
				t.Errorf("random page should render the selected concrete mode")
			}
			if tt.wantCountdownMS != "" && !strings.Contains(out, tt.wantCountdownMS) {
				t.Errorf("rendered page does not contain %q", tt.wantCountdownMS)
			}
			if tt.wantNotRendered != "" && strings.Contains(out, tt.wantNotRendered) {
				t.Errorf("rendered page should not contain %q", tt.wantNotRendered)
			}
		})
	}
}

func TestValidateRandomModeDelegates(t *testing.T) {
	seed := testSeed()
	const difficulty = 4
	recent := time.Now().Add(-2 * time.Second)
	old := time.Now().Add(-time.Minute)

	tests := []struct {
		mode      string
		values    url.Values
		issuedAt  time.Time
		badValues url.Values
	}{
		{
			mode:      modeClick,
			values:    url.Values{"response": {clickToken(seed)}},
			issuedAt:  old,
			badValues: url.Values{"response": {"wrong"}},
		},
		{
			mode:      modeGrid,
			values:    url.Values{"response": {joinInts(staticTargets(seed, difficulty))}},
			issuedAt:  old,
			badValues: url.Values{"response": {joinInts(staticTargets(seed, difficulty)[1:])}},
		},
		{
			mode:      modeGridDynamic,
			values:    url.Values{"response": {joinInts(dynamicTargets(seed, difficulty))}},
			issuedAt:  old,
			badValues: url.Values{"response": {joinInts(dynamicTargets(seed, difficulty)[1:])}},
		},
		{
			mode:      modeLongPress,
			values:    url.Values{"duration": {fmt.Sprintf("%d", longPressDuration(seed, difficulty))}},
			issuedAt:  old,
			badValues: url.Values{"duration": {"1"}},
		},
		{
			mode:      modeSlide,
			values:    url.Values{"trajectory": {encodeTrajectoryTest(t, slidePathSamples(slidePath(seed, difficulty), 900))}},
			issuedAt:  old,
			badValues: url.Values{},
		},
		{
			mode:      modeSlideDynamic,
			values:    url.Values{"trajectory": {encodeTrajectoryTest(t, slidePathSamples(slideDynamicPath(seed, difficulty), 900))}},
			issuedAt:  recent,
			badValues: url.Values{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.mode, func(t *testing.T) {
			rule := testRule(modeRandom, difficulty)
			rule.Challenge.RandomModes = []string{tt.mode}

			if err := validateWithRule(t, rule, seed, tt.values, tt.issuedAt); err != nil {
				t.Fatalf("Validate() valid response error = %v", err)
			}
			if err := validateWithRule(t, rule, seed, tt.badValues, tt.issuedAt); err == nil {
				t.Fatal("Validate() accepted a bad response")
			}
		})
	}
}

func joinInts(values []int) string {
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = fmt.Sprintf("%d", v)
	}
	return strings.Join(parts, ",")
}
