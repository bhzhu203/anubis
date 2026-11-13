package config

import (
	"errors"
	"testing"
)

func TestErrorLogValid(t *testing.T) {
	tests := []struct {
		name string
		cfg  *ErrorLog
		err  error
	}{
		{name: "nil"},
		{name: "empty", cfg: &ErrorLog{}},
		{name: "disabled ignores file", cfg: &ErrorLog{Enabled: ptr(false)}},
		{
			name: "enabled with file",
			cfg:  &ErrorLog{Enabled: ptr(true), File: "/var/log/anubis/errors.log"},
		},
		{
			name: "enabled without file",
			cfg:  &ErrorLog{Enabled: ptr(true)},
			err:  ErrErrorLogMissingFile,
		},
		{
			name: "enabled with blank file",
			cfg:  &ErrorLog{Enabled: ptr(true), File: "  "},
			err:  ErrErrorLogMissingFile,
		},
		{
			name: "negative max bytes",
			cfg:  &ErrorLog{Enabled: ptr(true), File: "errors.log", MaxBytes: -1},
			err:  ErrErrorLogOutOfRange,
		},
		{
			name: "negative max backups",
			cfg:  &ErrorLog{Enabled: ptr(true), File: "errors.log", MaxBackups: -1},
			err:  ErrErrorLogOutOfRange,
		},
		{
			name: "negative max age",
			cfg:  &ErrorLog{Enabled: ptr(true), File: "errors.log", MaxAge: -1},
			err:  ErrErrorLogOutOfRange,
		},
		{
			name: "zero rotation values use defaults",
			cfg:  &ErrorLog{Enabled: ptr(true), File: "errors.log"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.cfg.Valid(); !errors.Is(err, tt.err) {
				t.Fatalf("wanted %v, got %v", tt.err, err)
			}
		})
	}
}

func TestErrorLogDefaults(t *testing.T) {
	var cfg *ErrorLog

	if cfg.GetEnabled() {
		t.Fatal("nil config should be disabled")
	}
	if got := cfg.GetFile(); got != "" {
		t.Fatalf("wanted empty file, got %q", got)
	}
	if got := cfg.GetMaxBytes(); got != ErrorLogDefaultMaxBytes {
		t.Fatalf("wanted %d, got %d", ErrorLogDefaultMaxBytes, got)
	}
	if got := cfg.GetMaxBackups(); got != ErrorLogDefaultMaxBackups {
		t.Fatalf("wanted %d, got %d", ErrorLogDefaultMaxBackups, got)
	}
	if got := cfg.GetMaxAge(); got != ErrorLogDefaultMaxAge {
		t.Fatalf("wanted %d, got %d", ErrorLogDefaultMaxAge, got)
	}
	if !cfg.GetCompress() {
		t.Fatal("compression should default to true")
	}
	if cfg.GetUseLocalTime() {
		t.Fatal("useLocalTime should default to false")
	}
	if !cfg.GetIncludeStack() {
		t.Fatal("includeStack should default to true")
	}

	cfg = &ErrorLog{
		Enabled:      ptr(true),
		File:         "errors.log",
		MaxBytes:     1024,
		MaxBackups:   1,
		MaxAge:       2,
		Compress:     ptr(false),
		UseLocalTime: ptr(true),
		IncludeStack: ptr(false),
	}

	if !cfg.GetEnabled() {
		t.Fatal("wanted enabled")
	}
	if got := cfg.GetMaxBytes(); got != 1024 {
		t.Fatalf("wanted 1024, got %d", got)
	}
	if got := cfg.GetMaxBackups(); got != 1 {
		t.Fatalf("wanted 1, got %d", got)
	}
	if got := cfg.GetMaxAge(); got != 2 {
		t.Fatalf("wanted 2, got %d", got)
	}
	if cfg.GetCompress() || !cfg.GetUseLocalTime() || cfg.GetIncludeStack() {
		t.Fatal("explicit boolean values were not honored")
	}
}
