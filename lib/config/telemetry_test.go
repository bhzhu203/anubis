package config

import (
	"errors"
	"testing"
)

func TestTelemetryValid(t *testing.T) {
	tests := []struct {
		name string
		cfg  *Telemetry
		err  error
	}{
		{name: "nil"},
		{name: "defaults", cfg: &Telemetry{}},
		{
			name: "max values",
			cfg: &Telemetry{
				MaxNetworks:   TelemetryMaxNetworks,
				MaxEvents:     TelemetryMaxEvents,
				MaxUserAgents: TelemetryMaxUserAgents,
				TopN:          TelemetryMaxTopN,
			},
		},
		{name: "negative networks", cfg: &Telemetry{MaxNetworks: -1}, err: ErrInvalidTelemetryNetworks},
		{name: "too many networks", cfg: &Telemetry{MaxNetworks: TelemetryMaxNetworks + 1}, err: ErrInvalidTelemetryNetworks},
		{name: "negative events", cfg: &Telemetry{MaxEvents: -1}, err: ErrInvalidTelemetryEvents},
		{name: "too many events", cfg: &Telemetry{MaxEvents: TelemetryMaxEvents + 1}, err: ErrInvalidTelemetryEvents},
		{name: "negative user agents", cfg: &Telemetry{MaxUserAgents: -1}, err: ErrInvalidTelemetryUserAgents},
		{name: "too many user agents", cfg: &Telemetry{MaxUserAgents: TelemetryMaxUserAgents + 1}, err: ErrInvalidTelemetryUserAgents},
		{name: "negative top n", cfg: &Telemetry{TopN: -1}, err: ErrInvalidTelemetryTopN},
		{name: "too large top n", cfg: &Telemetry{TopN: TelemetryMaxTopN + 1}, err: ErrInvalidTelemetryTopN},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.cfg.Valid(); !errors.Is(err, tt.err) {
				t.Fatalf("wanted %v, got %v", tt.err, err)
			}
		})
	}
}

func TestTelemetryDefaults(t *testing.T) {
	var cfg *Telemetry

	if got := cfg.GetMaxNetworks(); got != TelemetryDefaultNetworks {
		t.Fatalf("wanted %d, got %d", TelemetryDefaultNetworks, got)
	}
	if got := cfg.GetMaxEvents(); got != TelemetryDefaultEvents {
		t.Fatalf("wanted %d, got %d", TelemetryDefaultEvents, got)
	}
	if got := cfg.GetMaxUserAgents(); got != TelemetryDefaultUserAgents {
		t.Fatalf("wanted %d, got %d", TelemetryDefaultUserAgents, got)
	}
	if got := cfg.GetTopN(); got != TelemetryDefaultTopN {
		t.Fatalf("wanted %d, got %d", TelemetryDefaultTopN, got)
	}
	if !cfg.GetRuntimeStats() {
		t.Fatal("runtime stats should default to true")
	}

	cfg = &Telemetry{
		MaxNetworks:   10,
		MaxEvents:     20,
		MaxUserAgents: 30,
		TopN:          40,
		RuntimeStats:  ptr(false),
	}
	if got := cfg.GetMaxNetworks(); got != 10 {
		t.Fatalf("wanted 10, got %d", got)
	}
	if got := cfg.GetMaxEvents(); got != 20 {
		t.Fatalf("wanted 20, got %d", got)
	}
	if got := cfg.GetMaxUserAgents(); got != 30 {
		t.Fatalf("wanted 30, got %d", got)
	}
	if got := cfg.GetTopN(); got != 40 {
		t.Fatalf("wanted 40, got %d", got)
	}
	if cfg.GetRuntimeStats() {
		t.Fatal("runtime stats should be false")
	}
}

func TestMetricsTelemetryValidation(t *testing.T) {
	m := &Metrics{
		Bind:    ":9090",
		Network: "tcp",
		Telemetry: &Telemetry{
			Enabled:     true,
			MaxNetworks: TelemetryMaxNetworks + 1,
		},
	}

	if err := m.Valid(); !errors.Is(err, ErrInvalidTelemetryNetworks) {
		t.Fatalf("wanted telemetry error, got %v", err)
	}
	if m.GetTelemetry() == nil {
		t.Fatal("GetTelemetry returned nil")
	}

	var nilMetrics *Metrics
	if nilMetrics.GetTelemetry() != nil {
		t.Fatal("nil metrics should return nil telemetry")
	}
}
