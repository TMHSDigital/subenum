package scan

import (
	"fmt"
	"strings"

	"github.com/TMHSDigital/subenum/internal/validate"
)

// scope holds -exclude patterns (#87). An exact pattern excludes that one
// name; "*.parent" excludes every name below parent, but not parent itself,
// which is how bug-bounty programs usually write out-of-scope hosts.
type scope struct {
	exact    map[string]struct{}
	suffixes map[string]struct{} // "*.x" patterns, stored as "x"
}

// normalizePattern puts a pattern in the form targets are scanned in:
// lowercase, no trailing dot, IDNs in punycode (#152). A pattern that cannot
// be converted is left as is, so ValidateExcludes rejects it.
func normalizePattern(p string) string {
	// IDNA maps the original case; lowercasing first would turn İ and ẞ
	// into other names (#588).
	n := strings.TrimSuffix(strings.TrimSpace(p), ".")
	if ascii, err := validate.ToASCII(n); err == nil {
		return strings.ToLower(ascii)
	}
	return strings.ToLower(n)
}

// ValidateExcludes checks that every pattern is a domain or *.domain.
func ValidateExcludes(patterns []string) error {
	for _, p := range patterns {
		n := normalizePattern(p)
		if err := validate.Domain(strings.TrimPrefix(n, "*.")); err != nil {
			return fmt.Errorf("invalid {exclude} pattern %q: %w", p, err)
		}
	}
	return nil
}

func newScope(patterns []string) *scope {
	s := &scope{exact: make(map[string]struct{}), suffixes: make(map[string]struct{})}
	for _, p := range patterns {
		n := normalizePattern(p)
		if suffix, ok := strings.CutPrefix(n, "*."); ok {
			s.suffixes[suffix] = struct{}{}
		} else if n != "" {
			s.exact[n] = struct{}{}
		}
	}
	return s
}

// empty reports whether no pattern excludes anything.
func (s *scope) empty() bool {
	return s == nil || (len(s.exact) == 0 && len(s.suffixes) == 0)
}

// excluded reports whether name is out of scope.
func (s *scope) excluded(name string) bool {
	if s == nil {
		return false
	}
	name = strings.ToLower(name)
	if _, ok := s.exact[name]; ok {
		return true
	}
	return s.subtreeExcluded(parentOf(name))
}

// subtreeExcluded reports whether every name below parent is out of scope,
// so expanding parent would only produce excluded candidates: a "*.x"
// pattern has x equal to parent or to one of its suffixes after a dot. Those
// are looked up one by one, so the cost is one lookup per label of parent
// however many patterns there are, with no allocation (#579).
func (s *scope) subtreeExcluded(parent string) bool {
	if s == nil || len(s.suffixes) == 0 {
		return false
	}
	parent = strings.ToLower(parent)
	for {
		if _, ok := s.suffixes[parent]; ok {
			return true
		}
		i := strings.IndexByte(parent, '.')
		if i < 0 {
			return false
		}
		parent = parent[i+1:]
	}
}

func parentOf(name string) string {
	if i := strings.IndexByte(name, '.'); i >= 0 {
		return name[i+1:]
	}
	return ""
}

// Excluder returns a test of whether a name is out of scope under the
// -exclude patterns, using the same rules as a scan. The patterns are parsed
// once, so a caller checking many names builds one Excluder (#349).
func Excluder(patterns []string) func(name string) bool {
	return newScope(patterns).excluded
}

// targetExcluded reports whether a scan of domain is refused: domain is out
// of scope itself, or every name below it is.
func (s *scope) targetExcluded(domain string) bool {
	return s.excluded(domain) || s.subtreeExcluded(domain)
}

// TargetOutOfScope reports whether the -exclude patterns rule out a scan of
// domain, by the rule a scan's preflight refuses it with. Work done for a
// target before its scan (-axfr, passive sources, the -dry-run preflight)
// checks it first, so a refused target gets no query at all (#372).
func TargetOutOfScope(patterns []string, domain string) bool {
	return len(patterns) > 0 && newScope(patterns).targetExcluded(domain)
}
