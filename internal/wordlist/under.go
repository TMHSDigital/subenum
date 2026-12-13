package wordlist

import (
	"slices"
	"strings"

	"github.com/TMHSDigital/subenum/internal/validate"
)

// Under collects the names a passive source proposes for a domain:
// relative to it, normalized as wordlist entries, without duplicates
// (#521). The domain itself, names outside it and invalid names are
// dropped.
type Under struct {
	domain string
	set    map[string]bool
}

// NewUnder returns an empty set for names under domain.
func NewUnder(domain string) *Under {
	return &Under{domain: strings.ToLower(strings.TrimSuffix(domain, ".")), set: map[string]bool{}}
}

// Add adds name if it is under the domain. A certificate name may be a
// wildcard: with wildcard set, "*.dev" adds its parent, "dev".
func (u *Under) Add(name string, wildcard bool) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if wildcard {
		name = strings.TrimPrefix(name, "*.")
	}
	if !isASCII(name) {
		// A host in Unicode, its domain part included, is matched in its
		// punycode form, as the target is (#610); converted in its own
		// case, as Normalize does.
		a, err := validate.ToASCII(name)
		if err != nil {
			return
		}
		name = a
	}
	name = strings.ToLower(name)
	rel, ok := strings.CutSuffix(name, "."+u.domain)
	if !ok || rel == "" {
		return
	}
	if norm, ok := Normalize(rel); ok {
		u.set[norm] = true
	}
}

// Len is how many names the set holds.
func (u *Under) Len() int { return len(u.set) }

// Sorted returns the names, sorted.
func (u *Under) Sorted() []string {
	out := make([]string, 0, len(u.set))
	for n := range u.set {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}
