package config

import (
	"errors"
	"fmt"
	"strings"
)

var (
	ErrInvalidErrorLogConfig = errors.New("config.ErrorLog: invalid configuration")
	ErrErrorLogMissingFile   = errors.New("config.ErrorLog: file is required when enabled")
	ErrErrorLogOutOfRange    = errors.New("config.ErrorLog: value out of range")
)

const (
	ErrorLogDefaultMaxBytes   = 104857600 // 100 Mi
	ErrorLogDefaultMaxBackups = 3
	ErrorLogDefaultMaxAge     = 7
)

// ErrorLog configures a dedicated, opt-in log sink for server error responses
// and recovered panics. It is intentionally separate from the general logging
// sink so administrators can keep verbose crash diagnostics without changing
// the log lines their fail2ban pipelines match on.
type ErrorLog struct {
	Enabled      *bool  `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	File         string `json:"file,omitempty" yaml:"file,omitempty"`
	MaxBytes     int64  `json:"maxBytes,omitempty" yaml:"maxBytes,omitempty"`
	MaxBackups   int    `json:"maxBackups,omitempty" yaml:"maxBackups,omitempty"`
	MaxAge       int    `json:"maxAge,omitempty" yaml:"maxAge,omitempty"`
	Compress     *bool  `json:"compress,omitempty" yaml:"compress,omitempty"`
	UseLocalTime *bool  `json:"useLocalTime,omitempty" yaml:"useLocalTime,omitempty"`
	IncludeStack *bool  `json:"includeStack,omitempty" yaml:"includeStack,omitempty"`
}

func (c *ErrorLog) GetEnabled() bool {
	if c == nil || c.Enabled == nil {
		return false
	}
	return *c.Enabled
}

func (c *ErrorLog) GetFile() string {
	if c == nil {
		return ""
	}
	return c.File
}

func (c *ErrorLog) GetMaxBytes() int64 {
	if c == nil || c.MaxBytes <= 0 {
		return ErrorLogDefaultMaxBytes
	}
	return c.MaxBytes
}

func (c *ErrorLog) GetMaxBackups() int {
	if c == nil || c.MaxBackups <= 0 {
		return ErrorLogDefaultMaxBackups
	}
	return c.MaxBackups
}

func (c *ErrorLog) GetMaxAge() int {
	if c == nil || c.MaxAge <= 0 {
		return ErrorLogDefaultMaxAge
	}
	return c.MaxAge
}

func (c *ErrorLog) GetCompress() bool {
	if c == nil || c.Compress == nil {
		return true
	}
	return *c.Compress
}

func (c *ErrorLog) GetUseLocalTime() bool {
	if c == nil || c.UseLocalTime == nil {
		return false
	}
	return *c.UseLocalTime
}

func (c *ErrorLog) GetIncludeStack() bool {
	if c == nil || c.IncludeStack == nil {
		return true
	}
	return *c.IncludeStack
}

func (c *ErrorLog) Valid() error {
	if !c.GetEnabled() {
		return nil
	}

	var errs []error

	if strings.TrimSpace(c.File) == "" {
		errs = append(errs, ErrErrorLogMissingFile)
	}

	if c.MaxBytes < 0 {
		errs = append(errs, fmt.Errorf("%w: maxBytes %d must be greater than or equal to zero", ErrErrorLogOutOfRange, c.MaxBytes))
	}

	if c.MaxBackups < 0 {
		errs = append(errs, fmt.Errorf("%w: maxBackups %d must be greater than or equal to zero", ErrErrorLogOutOfRange, c.MaxBackups))
	}

	if c.MaxAge < 0 {
		errs = append(errs, fmt.Errorf("%w: maxAge %d must be greater than or equal to zero", ErrErrorLogOutOfRange, c.MaxAge))
	}

	if len(errs) != 0 {
		return errors.Join(ErrInvalidErrorLogConfig, errors.Join(errs...))
	}

	return nil
}
