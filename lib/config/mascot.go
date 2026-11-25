package config

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/TecharoHQ/anubis/internal/glob"
)

// ErrInvalidMascot is returned when the mascot configuration cannot be used.
var ErrInvalidMascot = errors.New("config.Mascot is invalid")

// Mascot configures per-host mascot animation variants. Requests whose Host
// matches a pattern are served the image files from
// static/img/variants/<variant>/; everything else keeps the default images at
// static/img/.
type Mascot struct {
	// Hosts maps a hostname pattern to a variant name. Patterns follow the
	// same glob syntax as RedirectDomains ("*" matches any run of characters).
	Hosts map[string]string `json:"hosts,omitempty" yaml:"hosts,omitempty"`
}

func (m *Mascot) Valid() error {
	if m == nil {
		return nil
	}

	var errs []error

	for host, variant := range m.Hosts {
		if strings.TrimSpace(host) == "" {
			errs = append(errs, fmt.Errorf("%w: host pattern is empty", ErrInvalidMascot))
		}
		if strings.ContainsAny(host, "/:") {
			errs = append(errs, fmt.Errorf("%w: host pattern %q must be a bare hostname, not a URL or host:port", ErrInvalidMascot, host))
		}
		if variant == "" || variant == "." || variant == ".." ||
			strings.ContainsAny(variant, `/\ `) {
			errs = append(errs, fmt.Errorf("%w: variant %q for host %q is not a plain directory name", ErrInvalidMascot, variant, host))
		}
	}

	if len(errs) != 0 {
		return errors.Join(errs...)
	}

	return nil
}

// VariantFor returns the variant configured for the given Host header value.
// It returns "" when the default mascot applies. An exact hostname match wins
// over glob patterns; glob patterns are evaluated in sorted order.
func (m *Mascot) VariantFor(host string) string {
	if m == nil || len(m.Hosts) == 0 {
		return ""
	}

	h := normalizeHost(host)
	if h == "" {
		return ""
	}

	if variant, ok := m.Hosts[h]; ok {
		return variant
	}

	patterns := make([]string, 0, len(m.Hosts))
	for pattern := range m.Hosts {
		patterns = append(patterns, pattern)
	}
	sort.Strings(patterns)

	for _, pattern := range patterns {
		if glob.Glob(strings.ToLower(pattern), h) {
			return m.Hosts[pattern]
		}
	}

	return ""
}

func normalizeHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}

	if strings.HasPrefix(host, "[") {
		// Bracketed IPv6 literal, possibly with a port.
		if idx := strings.IndexByte(host, ']'); idx >= 0 {
			host = host[1:idx]
		}
	} else if strings.Count(host, ":") == 1 {
		// host:port; a bare IPv6 literal has several colons and is left alone.
		if idx := strings.LastIndexByte(host, ':'); idx >= 0 {
			host = host[:idx]
		}
	}

	return strings.ToLower(strings.TrimSuffix(host, "."))
}
