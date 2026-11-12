package config

import (
	"errors"
	"fmt"
)

var (
	ErrInvalidTelemetryConfig     = errors.New("config: invalid telemetry configuration")
	ErrInvalidTelemetryNetworks   = errors.New("config.Metrics.Telemetry: maxNetworks must be between 0 and 8192")
	ErrInvalidTelemetryEvents     = errors.New("config.Metrics.Telemetry: maxEvents must be between 0 and 4096")
	ErrInvalidTelemetryUserAgents = errors.New("config.Metrics.Telemetry: maxUserAgents must be between 0 and 8192")
	ErrInvalidTelemetryTopN       = errors.New("config.Metrics.Telemetry: topN must be between 0 and 500")
)

const (
	TelemetryDefaultNetworks   = 1024
	TelemetryDefaultEvents     = 100
	TelemetryDefaultUserAgents = 512
	TelemetryDefaultTopN       = 20

	TelemetryMaxNetworks   = 8192
	TelemetryMaxEvents     = 4096
	TelemetryMaxUserAgents = 8192
	TelemetryMaxTopN       = 500
)

type Telemetry struct {
	Enabled       bool  `json:"enabled" yaml:"enabled"`
	MaxNetworks   int   `json:"maxNetworks,omitempty" yaml:"maxNetworks,omitempty"`
	MaxEvents     int   `json:"maxEvents,omitempty" yaml:"maxEvents,omitempty"`
	MaxUserAgents int   `json:"maxUserAgents,omitempty" yaml:"maxUserAgents,omitempty"`
	TopN          int   `json:"topN,omitempty" yaml:"topN,omitempty"`
	RuntimeStats  *bool `json:"runtimeStats,omitempty" yaml:"runtimeStats,omitempty"`
}

func (t *Telemetry) Valid() error {
	if t == nil {
		return nil
	}

	var errs []error

	if t.MaxNetworks < 0 || t.MaxNetworks > TelemetryMaxNetworks {
		errs = append(errs, fmt.Errorf("%w: %d", ErrInvalidTelemetryNetworks, t.MaxNetworks))
	}

	if t.MaxEvents < 0 || t.MaxEvents > TelemetryMaxEvents {
		errs = append(errs, fmt.Errorf("%w: %d", ErrInvalidTelemetryEvents, t.MaxEvents))
	}

	if t.MaxUserAgents < 0 || t.MaxUserAgents > TelemetryMaxUserAgents {
		errs = append(errs, fmt.Errorf("%w: %d", ErrInvalidTelemetryUserAgents, t.MaxUserAgents))
	}

	if t.TopN < 0 || t.TopN > TelemetryMaxTopN {
		errs = append(errs, fmt.Errorf("%w: %d", ErrInvalidTelemetryTopN, t.TopN))
	}

	if len(errs) != 0 {
		return errors.Join(ErrInvalidTelemetryConfig, errors.Join(errs...))
	}

	return nil
}

func (t *Telemetry) GetMaxNetworks() int {
	if t == nil || t.MaxNetworks <= 0 {
		return TelemetryDefaultNetworks
	}
	return t.MaxNetworks
}

func (t *Telemetry) GetMaxEvents() int {
	if t == nil || t.MaxEvents <= 0 {
		return TelemetryDefaultEvents
	}
	return t.MaxEvents
}

func (t *Telemetry) GetMaxUserAgents() int {
	if t == nil || t.MaxUserAgents <= 0 {
		return TelemetryDefaultUserAgents
	}
	return t.MaxUserAgents
}

func (t *Telemetry) GetTopN() int {
	if t == nil || t.TopN <= 0 {
		return TelemetryDefaultTopN
	}
	return t.TopN
}

func (t *Telemetry) GetRuntimeStats() bool {
	if t == nil || t.RuntimeStats == nil {
		return true
	}
	return *t.RuntimeStats
}
