package policy

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/TecharoHQ/anubis/internal"
	"github.com/TecharoHQ/anubis/internal/glob"
	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/policy/checker"
)

// DomainChecker matches the hostname a rule is allowed to apply to. Include
// rules apply only to listed domains; Exclude rules apply everywhere else.
type DomainChecker struct {
	patterns       []string
	exclude        bool
	subrequestMode bool
	hash           string
}

func NewDomainChecker(cfg *config.DomainRules, subrequestMode bool) (checker.Impl, error) {
	if cfg == nil {
		return nil, fmt.Errorf("%w: missing domain rules", config.ErrBotDomainsEmpty)
	}

	include := len(cfg.Include) != 0
	if include && len(cfg.Exclude) != 0 {
		return nil, config.ErrBotDomainsIncludeAndExclude
	}

	patterns := cfg.Exclude
	if include {
		patterns = cfg.Include
	}
	if len(patterns) == 0 {
		return nil, config.ErrBotDomainsEmpty
	}

	normalized := make([]string, 0, len(patterns))
	for _, pattern := range patterns {
		pattern = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pattern)), ".")
		if pattern == "" {
			return nil, fmt.Errorf("%w: empty pattern", config.ErrInvalidDomainPattern)
		}
		normalized = append(normalized, pattern)
	}

	kind := "exclude"
	if include {
		kind = "include"
	}

	return &DomainChecker{
		patterns:       normalized,
		exclude:        !include,
		subrequestMode: subrequestMode,
		hash:           internal.FastHash("domains:" + kind + ":" + strings.Join(normalized, ",")),
	}, nil
}

func (dc *DomainChecker) Check(r *http.Request) (bool, error) {
	host := RequestHostname(r, dc.subrequestMode)
	if host == "" {
		// Without a hostname the binding cannot be satisfied. This keeps a
		// domain-scoped rule from accidentally applying to every request.
		return false, nil
	}

	matched := false
	for _, pattern := range dc.patterns {
		if pattern == host || (strings.Contains(pattern, glob.GLOB) && glob.Glob(pattern, host)) {
			matched = true
			break
		}
	}

	if dc.exclude {
		return !matched, nil
	}
	return matched, nil
}

func (dc *DomainChecker) Hash() string {
	return dc.hash
}
