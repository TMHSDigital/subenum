package labzone

import (
	"fmt"
	"slices"
	"strings"
)

// Name is a name a zone defines, with the record types it holds: a lookup
// of one of them finds it (#529).
type Name struct {
	Name  string   `json:"name"`
	Types []string `json:"types"`
}

// types lists the record types e holds, in a fixed order.
func (e *entry) types() []string {
	var out []string
	for _, t := range []struct {
		name string
		has  bool
	}{
		{"A", len(e.a) > 0}, {"AAAA", len(e.aaaa) > 0}, {"CNAME", e.cname != ""},
		{"NS", len(e.ns) > 0}, {"MX", len(e.mx) > 0}, {"SRV", len(e.srv) > 0},
		{"HTTPS", len(e.https) > 0}, {"TXT", len(e.txt) > 0},
	} {
		if t.has {
			out = append(out, t.name)
		}
	}
	return out
}

// Names lists, in the order the file defines them, the names under origin
// that the zone defines with records, and the names it makes fail with
// TIMEOUT, SERVFAIL or REFUSED: the right answers a scan of origin is
// scored against. The apex and wildcards are left out, as are names
// defined as NXDOMAIN, which do not exist (#529).
func (z *Zone) Names(origin string) (defined []Name, failing []string) {
	for _, rel := range z.order {
		e := z.entries[rel]
		if rel == "" {
			continue
		}
		full := rel + "." + origin
		switch {
		case e.failure == "NXDOMAIN":
		case e.fail != nil:
			failing = append(failing, full)
		default:
			if types := e.types(); len(types) > 0 {
				defined = append(defined, Name{Name: full, Types: types})
			}
		}
	}
	return defined, failing
}

// Score is how a scan of a lab zone did against the names the zone defines
// (#529).
type Score struct {
	Defined int `json:"defined"` // names the zone defines
	Found   int `json:"found"`   // of them, the ones the scan reported
	// Missed are the defined names the scan did not report, with the record
	// types that would find each.
	Missed []Name `json:"missed,omitempty"`
	// Failing are the names the zone makes fail (TIMEOUT, SERVFAIL,
	// REFUSED): no scan can find them, and they show up as inconclusive.
	Failing []string `json:"failing,omitempty"`
	// Undefined are results the zone does not define, such as names a
	// wildcard answers: false positives.
	Undefined []string `json:"undefined,omitempty"`
}

// Score compares found, the names a scan of origin reported, with the names
// the zone defines. A name outside reports true for is out of the scan's
// scope (-exclude): it is neither defined nor missed. outside may be nil.
func (z *Zone) Score(origin string, found []string, outside func(name string) bool) Score {
	defined, failing := z.Names(origin)
	if outside != nil {
		defined = slices.DeleteFunc(defined, func(n Name) bool { return outside(n.Name) })
		failing = slices.DeleteFunc(failing, outside)
	}
	got := map[string]bool{}
	for _, n := range found {
		got[strings.ToLower(strings.TrimSuffix(n, "."))] = true
	}
	s := Score{Defined: len(defined), Failing: failing}
	inZone := map[string]bool{}
	for _, d := range defined {
		inZone[d.Name] = true
		if got[d.Name] {
			s.Found++
		} else {
			s.Missed = append(s.Missed, d)
		}
	}
	for n := range got {
		if !inZone[n] {
			s.Undefined = append(s.Undefined, n)
		}
	}
	slices.Sort(s.Undefined)
	return s
}

// Lines is the score as the lines the CLI and the TUI show at the end of a
// lab target (#529, #593): found of defined, then the names missed with the
// record types that find them, the names the scenario makes fail, and the
// results it does not define, each relative to origin.
func (s Score) Lines(origin string) []string {
	rel := func(name string) string { return strings.TrimSuffix(name, "."+origin) }
	lines := []string{fmt.Sprintf("Lab score for %s: found %d of the %d names the scenario defines", origin, s.Found, s.Defined)}
	if len(s.Missed) > 0 {
		var missed []string
		for _, m := range s.Missed {
			missed = append(missed, fmt.Sprintf("%s (%s)", rel(m.Name), strings.Join(m.Types, ", ")))
		}
		lines = append(lines, "  missed: "+strings.Join(missed, ", "))
	}
	if len(s.Failing) > 0 {
		var failing []string
		for _, n := range s.Failing {
			failing = append(failing, rel(n))
		}
		lines = append(lines, "  made to fail by the scenario: "+strings.Join(failing, ", "))
	}
	if len(s.Undefined) > 0 {
		var undefined []string
		for _, n := range s.Undefined {
			undefined = append(undefined, rel(n))
		}
		lines = append(lines, "  reported but not in the scenario: "+strings.Join(undefined, ", "))
	}
	return lines
}
