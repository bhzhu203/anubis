package interactive

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/lib/challenge"
	"github.com/TecharoHQ/anubis/lib/localization"
	"github.com/a-h/templ"
)

//go:generate ./build.sh
//go:generate go tool github.com/a-h/templ/cmd/templ generate

//go:embed static/app.js
var appJS []byte

const (
	modeClick        = "click"
	modeGrid         = "grid"
	modeGridDynamic  = "grid-dynamic"
	modeLongPress    = "long-press"
	modeSlide        = "slide"
	modeSlideDynamic = "slide-dynamic"
	modeRandom       = "random"

	gridSize                       = 3
	maxGridTargets                 = 5
	dynamicDefaultCountdownMS      = 6000
	slideDynamicDefaultCountdownMS = 10000

	slideViewWidth                  = 320
	slideViewHeight                 = 240
	slidePathSegments               = 64
	slideMinSamples                 = 8
	slideMaxSamples                 = 256
	slideMinQuarters                = 3
	slideMinDurationMS              = 180
	slideMaxDurationMS              = 30000
	slidePathBaseAmplitude          = 46
	slidePathAmplitudePerLevel      = 5
	slidePathMaxLevel               = 5
	slideStartRadius                = 30.0
	slideEndRadius                  = 30.0
	slideCorridorRadius             = 30.0
	slideMaxStep                    = 200.0
	slideDynamicDurationToleranceMS = 750
	slideDynamicElapsedGrace        = 15 * time.Second

	clickMinElapsed            = 150 * time.Millisecond
	gridPerTargetMinElapsed    = 120 * time.Millisecond
	dynamicPerTargetMinElapsed = 250 * time.Millisecond
	slideMinElapsed            = 250 * time.Millisecond
)

func init() {
	challenge.Register(modeClick, &impl{mode: modeClick})
	challenge.Register(modeGrid, &impl{mode: modeGrid})
	challenge.Register(modeGridDynamic, &impl{mode: modeGridDynamic})
	challenge.Register(modeLongPress, &impl{mode: modeLongPress})
	challenge.Register(modeSlide, &impl{mode: modeSlide})
	challenge.Register(modeSlideDynamic, &impl{mode: modeSlideDynamic})
	challenge.Register(modeRandom, &impl{mode: modeRandom})
}

type impl struct {
	mode string
}

func (i *impl) Setup(mux *http.ServeMux) error { return nil }

func renderAppJS(ctx context.Context, out io.Writer) error {
	if _, err := fmt.Fprint(out, `<script type="module">`); err != nil {
		return err
	}
	if _, err := out.Write(appJS); err != nil {
		return err
	}
	_, err := fmt.Fprint(out, "</script>")
	return err
}

type slidePoint struct {
	X int `json:"x"`
	Y int `json:"y"`
}

type PageConfig struct {
	Mode               string            `json:"mode"`
	ChallengeID        string            `json:"challengeId"`
	PassURL            string            `json:"passUrl"`
	GridSize           int               `json:"gridSize,omitempty"`
	Targets            []int             `json:"targets,omitempty"`
	CountdownMS        int               `json:"countdownMs,omitempty"`
	RandomizeOnFailure bool              `json:"randomizeOnFailure,omitempty"`
	DurationMS         int               `json:"durationMs,omitempty"`
	ResponseToken      string            `json:"responseToken,omitempty"`
	ViewWidth          int               `json:"viewWidth,omitempty"`
	ViewHeight         int               `json:"viewHeight,omitempty"`
	Path               []slidePoint      `json:"path,omitempty"`
	Strings            map[string]string `json:"strings"`
}

func localizedStrings(loc *localization.SimpleLocalizer) map[string]string {
	return map[string]string{
		"click_instruction":         loc.T("interactive_click_instruction"),
		"click_label":               loc.T("interactive_click_label"),
		"grid_instruction":          loc.T("interactive_grid_instruction"),
		"grid_wrong":                loc.T("interactive_grid_wrong"),
		"grid_dynamic_instruction":  loc.T("interactive_grid_dynamic_instruction"),
		"grid_dynamic_wrong":        loc.T("interactive_grid_dynamic_wrong"),
		"grid_dynamic_timeout":      loc.T("interactive_grid_dynamic_timeout"),
		"long_press_instruction":    loc.T("interactive_long_press_instruction"),
		"long_press_early":          loc.T("interactive_long_press_early"),
		"slide_instruction":         loc.T("interactive_slide_instruction"),
		"slide_start_hint":          loc.T("interactive_slide_start_hint"),
		"slide_off_path":            loc.T("interactive_slide_off_path"),
		"slide_early":               loc.T("interactive_slide_early"),
		"slide_label":               loc.T("interactive_slide_label"),
		"slide_dynamic_instruction": loc.T("interactive_slide_dynamic_instruction"),
		"slide_timeout":             loc.T("interactive_slide_timeout"),
		"slide_seconds":             loc.T("interactive_slide_seconds"),
		"tile_label":                loc.T("interactive_tile_label"),
		"error":                     loc.T("interactive_error"),
	}
}

func (i *impl) Issue(w http.ResponseWriter, r *http.Request, lg *slog.Logger, in *challenge.IssueInput) (templ.Component, error) {
	if err := in.Valid(); err != nil {
		return nil, err
	}

	u, err := r.URL.Parse(anubis.BasePrefix + "/.within.website/x/cmd/anubis/api/pass-challenge")
	if err != nil {
		return nil, fmt.Errorf("can't render page: %w", err)
	}

	q := u.Query()
	q.Set("redir", r.URL.String())
	q.Set("id", in.Challenge.ID)
	u.RawQuery = q.Encode()

	seed, err := decodeSeed(in.Challenge)
	if err != nil {
		return nil, err
	}

	difficulty := in.Rule.Challenge.Difficulty
	actualMode := i.mode
	if actualMode == modeRandom {
		actualMode = randomInteractiveMode(seed, in.Rule.Challenge.RandomModes)
	}

	loc := localization.GetLocalizer(r)
	cfg := PageConfig{
		Mode:               actualMode,
		ChallengeID:        in.Challenge.ID,
		PassURL:            u.String(),
		RandomizeOnFailure: i.mode == modeRandom,
		Strings:            localizedStrings(loc),
	}

	switch actualMode {
	case modeClick:
		cfg.ResponseToken = clickToken(seed)
	case modeGrid:
		cfg.GridSize = gridSize
		cfg.Targets = staticTargets(seed, difficulty)
	case modeGridDynamic:
		cfg.GridSize = gridSize
		cfg.Targets = dynamicTargets(seed, difficulty)
		cfg.CountdownMS = configuredCountdownMS(in.Rule.Challenge.CountdownSeconds, dynamicDefaultCountdownMS)
	case modeLongPress:
		cfg.DurationMS = longPressDuration(seed, difficulty)
	case modeSlide:
		cfg.ViewWidth = slideViewWidth
		cfg.ViewHeight = slideViewHeight
		cfg.Path = slidePath(seed, difficulty)
	case modeSlideDynamic:
		cfg.ViewWidth = slideViewWidth
		cfg.ViewHeight = slideViewHeight
		cfg.Path = slideDynamicPath(seed, difficulty)
		cfg.CountdownMS = configuredCountdownMS(in.Rule.Challenge.CountdownSeconds, slideDynamicDefaultCountdownMS)
	default:
		return nil, fmt.Errorf("unknown interactive challenge mode: %q", actualMode)
	}

	return page(cfg, loc), nil
}

func (i *impl) Validate(r *http.Request, lg *slog.Logger, in *challenge.ValidateInput) error {
	if err := in.Valid(); err != nil {
		return challenge.NewError("validate", "invalid input", err)
	}

	seed, err := decodeSeed(in.Challenge)
	if err != nil {
		return challenge.NewError("validate", "invalid challenge", err)
	}

	difficulty := in.Rule.Challenge.Difficulty
	elapsed := time.Since(in.Challenge.IssuedAt)
	if elapsed < 0 {
		elapsed = 0
	}

	actualMode := i.mode
	if actualMode == modeRandom {
		actualMode = randomInteractiveMode(seed, in.Rule.Challenge.RandomModes)
	}

	switch actualMode {
	case modeClick:
		if elapsed < clickMinElapsed {
			return challenge.NewError("validate", "insufficient time", fmt.Errorf("%w: challenge solved too quickly", challenge.ErrFailed))
		}
		got := r.FormValue("response")
		if got == "" {
			return challenge.NewError("validate", "invalid response", fmt.Errorf("%w response", challenge.ErrMissingField))
		}
		want := clickToken(seed)
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			return challenge.NewError("validate", "invalid response", fmt.Errorf("%w: response did not match", challenge.ErrFailed))
		}
		return nil

	case modeGrid:
		want := staticTargets(seed, difficulty)
		if elapsed < time.Duration(len(want))*gridPerTargetMinElapsed {
			return challenge.NewError("validate", "insufficient time", fmt.Errorf("%w: challenge solved too quickly", challenge.ErrFailed))
		}
		got, err := parseGridResponse(r.FormValue("response"))
		if err != nil {
			return challenge.NewError("validate", "invalid response", err)
		}
		if !sameCellSet(got, want) {
			return challenge.NewError("validate", "invalid response", fmt.Errorf("%w: selected tiles did not match", challenge.ErrFailed))
		}
		return nil

	case modeGridDynamic:
		want := dynamicTargets(seed, difficulty)
		if elapsed < time.Duration(len(want))*dynamicPerTargetMinElapsed {
			return challenge.NewError("validate", "insufficient time", fmt.Errorf("%w: challenge solved too quickly", challenge.ErrFailed))
		}
		got, err := parseGridResponse(r.FormValue("response"))
		if err != nil {
			return challenge.NewError("validate", "invalid response", err)
		}
		if !slices.Equal(got, want) {
			return challenge.NewError("validate", "invalid response", fmt.Errorf("%w: selected tiles did not match", challenge.ErrFailed))
		}
		return nil

	case modeLongPress:
		want := longPressDuration(seed, difficulty)
		minElapsed := time.Duration(want*8/10) * time.Millisecond
		if elapsed < minElapsed {
			return challenge.NewError("validate", "insufficient time", fmt.Errorf("%w: challenge solved too quickly", challenge.ErrFailed))
		}
		gotStr := r.FormValue("duration")
		if gotStr == "" {
			return challenge.NewError("validate", "invalid response", fmt.Errorf("%w duration", challenge.ErrMissingField))
		}
		got, err := strconv.Atoi(gotStr)
		if err != nil || got < 0 {
			return challenge.NewError("validate", "invalid response", fmt.Errorf("%w: duration", challenge.ErrInvalidFormat))
		}
		tolerance := want / 4
		if tolerance < 300 {
			tolerance = 300
		}
		if tolerance > 700 {
			tolerance = 700
		}
		if absInt(got-want) > tolerance {
			return challenge.NewError("validate", "invalid response", fmt.Errorf("%w: hold duration did not match", challenge.ErrFailed))
		}
		return nil

	case modeSlide:
		return validateSlide(r, seed, difficulty, elapsed, slidePath(seed, difficulty), 0)
	case modeSlideDynamic:
		return validateSlide(r, seed, difficulty, elapsed, slideDynamicPath(seed, difficulty), configuredCountdownMS(in.Rule.Challenge.CountdownSeconds, slideDynamicDefaultCountdownMS))

	default:
		return challenge.NewError("validate", "invalid input", fmt.Errorf("%w: unknown mode %q", challenge.ErrInvalidInput, actualMode))
	}
}

func decodeSeed(chall *challenge.Challenge) ([]byte, error) {
	if chall == nil {
		return nil, fmt.Errorf("%w: challenge is nil", challenge.ErrInvalidInput)
	}
	seed, err := hex.DecodeString(chall.RandomData)
	if err != nil {
		return nil, fmt.Errorf("can't decode random data: %w", err)
	}
	if len(seed) == 0 {
		return nil, fmt.Errorf("random data is empty")
	}
	return seed, nil
}

type deterministicRand struct {
	seed    []byte
	label   string
	counter uint64
	buf     []byte
}

func newDeterministicRand(seed []byte, label string) *deterministicRand {
	return &deterministicRand{seed: seed, label: label}
}

func (r *deterministicRand) nextByte() byte {
	if len(r.buf) == 0 {
		h := sha256.New()
		h.Write(r.seed)
		h.Write([]byte(r.label))
		var counter [8]byte
		binary.BigEndian.PutUint64(counter[:], r.counter)
		h.Write(counter[:])
		r.buf = h.Sum(nil)
		r.counter++
	}
	b := r.buf[0]
	r.buf = r.buf[1:]
	return b
}

func (r *deterministicRand) nextUint32() uint32 {
	var b [4]byte
	for i := range b {
		b[i] = r.nextByte()
	}
	return binary.BigEndian.Uint32(b[:])
}

func (r *deterministicRand) intn(n int) int {
	if n <= 1 {
		return 0
	}
	return int(r.nextUint32() % uint32(n))
}

func (r *deterministicRand) shuffle(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	for i := n - 1; i > 0; i-- {
		j := r.intn(i + 1)
		out[i], out[j] = out[j], out[i]
	}
	return out
}

func gridTargetCount(difficulty int) int {
	n := difficulty
	if n < 1 {
		n = 1
	}
	if n > maxGridTargets {
		n = maxGridTargets
	}
	return n
}

func staticTargets(seed []byte, difficulty int) []int {
	perm := newDeterministicRand(seed, "grid").shuffle(gridSize * gridSize)
	n := gridTargetCount(difficulty)
	out := append([]int(nil), perm[:n]...)
	sort.Ints(out)
	return out
}

func dynamicTargets(seed []byte, difficulty int) []int {
	perm := newDeterministicRand(seed, "grid-dynamic").shuffle(gridSize * gridSize)
	n := gridTargetCount(difficulty)
	return append([]int(nil), perm[:n]...)
}

func clickToken(seed []byte) string {
	h := sha256.New()
	h.Write(seed)
	h.Write([]byte(":click"))
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

var randomInteractiveModes = []string{
	modeClick,
	modeGrid,
	modeGridDynamic,
	modeLongPress,
	modeSlide,
	modeSlideDynamic,
}

func randomModeCandidates(configured []string) []string {
	if len(configured) == 0 {
		return randomInteractiveModes
	}
	out := make([]string, 0, len(configured))
	for _, mode := range configured {
		if slices.Contains(randomInteractiveModes, mode) && !slices.Contains(out, mode) {
			out = append(out, mode)
		}
	}
	if len(out) == 0 {
		return randomInteractiveModes
	}
	return out
}

func randomInteractiveMode(seed []byte, configured []string) string {
	candidates := randomModeCandidates(configured)
	return candidates[newDeterministicRand(seed, "random-mode").intn(len(candidates))]
}

func slidePath(seed []byte, difficulty int) []slidePoint {
	return slidePathWithLabel(seed, difficulty, "slide")
}

func slideDynamicPath(seed []byte, difficulty int) []slidePoint {
	return slidePathWithLabel(seed, difficulty, "slide-dynamic")
}

func slidePathWithLabel(seed []byte, difficulty int, label string) []slidePoint {
	r := newDeterministicRand(seed, label)

	startX, endX := 46, slideViewWidth-46
	if r.intn(2) == 1 {
		startX, endX = endX, startX
	}

	curveDir := 1
	if r.intn(2) == 1 {
		curveDir = -1
	}

	level := difficulty
	if level < 0 {
		level = 0
	}
	if level > slidePathMaxLevel {
		level = slidePathMaxLevel
	}
	amplitude := slidePathBaseAmplitude + level*slidePathAmplitudePerLevel

	// 将起终点限制在中部，同时为弧线预留上下边距，避免路径贴边或被裁切。
	lowY, highY := 76, 164
	if curveDir > 0 {
		if limit := slideViewHeight - 40 - amplitude; limit < highY {
			highY = limit
		}
	} else {
		if limit := 40 + amplitude; limit > lowY {
			lowY = limit
		}
	}
	if highY < lowY {
		highY = lowY
	}
	startY := lowY + r.intn(highY-lowY+1)
	endY := lowY + r.intn(highY-lowY+1)

	c1x := float64(startX) + float64(endX-startX)/3.0
	c2x := float64(startX) + float64(endX-startX)*2.0/3.0
	c1y := float64(startY + curveDir*amplitude)
	c2y := float64(endY + curveDir*amplitude)

	points := make([]slidePoint, slidePathSegments+1)
	for idx := range points {
		t := float64(idx) / float64(slidePathSegments)
		points[idx] = slidePoint{
			X: int(math.Round(cubicBezier(float64(startX), c1x, c2x, float64(endX), t))),
			Y: int(math.Round(cubicBezier(float64(startY), c1y, c2y, float64(endY), t))),
		}
	}
	return points
}

func cubicBezier(p0, p1, p2, p3, t float64) float64 {
	mt := 1 - t
	return mt*mt*mt*p0 + 3*mt*mt*t*p1 + 3*mt*t*t*p2 + t*t*t*p3
}

type trajectorySample struct {
	X int
	Y int
	T int
}

func configuredCountdownMS(seconds *int, defaultMS int) int {
	if seconds != nil && *seconds > 0 {
		return *seconds * 1000
	}
	return defaultMS
}

func validateSlide(r *http.Request, seed []byte, difficulty int, elapsed time.Duration, path []slidePoint, countdownMS int) error {
	if elapsed < slideMinElapsed {
		return challenge.NewError("validate", "insufficient time", fmt.Errorf("%w: challenge solved too quickly", challenge.ErrFailed))
	}
	if countdownMS > 0 && elapsed > time.Duration(countdownMS)*time.Millisecond+slideDynamicElapsedGrace {
		return challenge.NewError("validate", "invalid response", fmt.Errorf("%w: challenge expired", challenge.ErrFailed))
	}

	raw := r.FormValue("trajectory")
	if raw == "" {
		return challenge.NewError("validate", "invalid response", fmt.Errorf("%w trajectory", challenge.ErrMissingField))
	}
	samples, err := decodeTrajectory(raw)
	if err != nil {
		return challenge.NewError("validate", "invalid response", err)
	}
	if len(samples) < slideMinSamples {
		return challenge.NewError("validate", "invalid response", fmt.Errorf("%w: too few trajectory samples", challenge.ErrInvalidFormat))
	}

	first := samples[0]
	last := samples[len(samples)-1]
	if slideDistance(first.X, first.Y, path[0].X, path[0].Y) > slideStartRadius {
		return challenge.NewError("validate", "invalid response", fmt.Errorf("%w: trajectory did not start at the start point", challenge.ErrFailed))
	}
	if slideDistance(last.X, last.Y, path[len(path)-1].X, path[len(path)-1].Y) > slideEndRadius {
		return challenge.NewError("validate", "invalid response", fmt.Errorf("%w: trajectory did not end at the end point", challenge.ErrFailed))
	}

	durationMS := last.T - first.T
	if durationMS < slideMinDurationMS {
		return challenge.NewError("validate", "invalid response", fmt.Errorf("%w: trajectory moved too quickly", challenge.ErrFailed))
	}
	maxDurationMS := slideMaxDurationMS
	if countdownMS > 0 {
		maxDurationMS = countdownMS + slideDynamicDurationToleranceMS
	}
	if durationMS > maxDurationMS {
		return challenge.NewError("validate", "invalid response", fmt.Errorf("%w: trajectory took too long", challenge.ErrFailed))
	}

	quarters := make([]bool, 4)
	for idx, sample := range samples {
		if idx > 0 {
			prev := samples[idx-1]
			if slideDistance(sample.X, sample.Y, prev.X, prev.Y) > slideMaxStep {
				return challenge.NewError("validate", "invalid response", fmt.Errorf("%w: trajectory jumped between samples", challenge.ErrFailed))
			}
		}
		dist, progress := slideDistanceToPath(sample, path)
		if dist > slideCorridorRadius {
			return challenge.NewError("validate", "invalid response", fmt.Errorf("%w: trajectory left the path", challenge.ErrFailed))
		}
		bucket := int(progress * 4)
		if bucket < 0 {
			bucket = 0
		}
		if bucket > 3 {
			bucket = 3
		}
		quarters[bucket] = true
	}

	covered := 0
	for _, ok := range quarters {
		if ok {
			covered++
		}
	}
	if covered < slideMinQuarters {
		return challenge.NewError("validate", "invalid response", fmt.Errorf("%w: trajectory did not cover the path", challenge.ErrFailed))
	}
	return nil
}

func decodeTrajectory(raw string) ([]trajectorySample, error) {
	data, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: trajectory encoding: %w", challenge.ErrInvalidFormat, err)
	}
	if len(data) < 1 || data[0] != 1 {
		return nil, fmt.Errorf("%w: unsupported trajectory format", challenge.ErrInvalidFormat)
	}
	payload := data[1:]
	if len(payload) == 0 || len(payload)%6 != 0 {
		return nil, fmt.Errorf("%w: trajectory length", challenge.ErrInvalidFormat)
	}
	count := len(payload) / 6
	if count > slideMaxSamples {
		return nil, fmt.Errorf("%w: too many trajectory samples", challenge.ErrInvalidFormat)
	}

	samples := make([]trajectorySample, 0, count)
	prevT := 0
	for idx := 0; idx < count; idx++ {
		off := idx * 6
		x := int(binary.LittleEndian.Uint16(payload[off : off+2]))
		y := int(binary.LittleEndian.Uint16(payload[off+2 : off+4]))
		t := int(binary.LittleEndian.Uint16(payload[off+4 : off+6]))
		if x > slideViewWidth || y > slideViewHeight {
			return nil, fmt.Errorf("%w: trajectory point out of range", challenge.ErrInvalidFormat)
		}
		if idx > 0 && t < prevT {
			return nil, fmt.Errorf("%w: trajectory timestamps are not monotonic", challenge.ErrInvalidFormat)
		}
		prevT = t
		samples = append(samples, trajectorySample{X: x, Y: y, T: t})
	}
	return samples, nil
}

func slideDistance(ax, ay, bx, by int) float64 {
	return math.Hypot(float64(ax-bx), float64(ay-by))
}

func slideDistanceToPath(sample trajectorySample, path []slidePoint) (float64, float64) {
	segments := len(path) - 1
	best := math.Inf(1)
	progress := 0.0
	for i := 0; i < segments; i++ {
		ax, ay := float64(path[i].X), float64(path[i].Y)
		bx, by := float64(path[i+1].X), float64(path[i+1].Y)
		dx, dy := bx-ax, by-ay
		lenSq := dx*dx + dy*dy
		t := 0.0
		if lenSq > 0 {
			t = ((float64(sample.X)-ax)*dx + (float64(sample.Y)-ay)*dy) / lenSq
			if t < 0 {
				t = 0
			} else if t > 1 {
				t = 1
			}
		}
		px, py := ax+dx*t, ay+dy*t
		dist := math.Hypot(float64(sample.X)-px, float64(sample.Y)-py)
		if dist < best {
			best = dist
			progress = (float64(i) + t) / float64(segments)
		}
	}
	return best, progress
}

func longPressDuration(seed []byte, difficulty int) int {
	r := newDeterministicRand(seed, "long-press")
	d := difficulty
	if d < 0 {
		d = 0
	}
	if d > 8 {
		d = 8
	}
	base := 1000 + d*150
	duration := base + r.intn(600)
	if duration > 5000 {
		duration = 5000
	}
	return duration
}

func parseGridResponse(raw string) ([]int, error) {
	if raw == "" {
		return nil, fmt.Errorf("%w response", challenge.ErrMissingField)
	}
	parts := strings.Split(raw, ",")
	if len(parts) > gridSize*gridSize {
		return nil, fmt.Errorf("%w: too many cells", challenge.ErrInvalidFormat)
	}
	out := make([]int, 0, len(parts))
	seen := make(map[int]struct{}, len(parts))
	for _, part := range parts {
		v, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("%w: cell index: %w", challenge.ErrInvalidFormat, err)
		}
		if v < 0 || v >= gridSize*gridSize {
			return nil, fmt.Errorf("%w: cell index out of range", challenge.ErrInvalidFormat)
		}
		if _, dup := seen[v]; dup {
			return nil, fmt.Errorf("%w: duplicate cell", challenge.ErrInvalidFormat)
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out, nil
}

func sameCellSet(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	aa := append([]int(nil), a...)
	bb := append([]int(nil), b...)
	sort.Ints(aa)
	sort.Ints(bb)
	return slices.Equal(aa, bb)
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}
