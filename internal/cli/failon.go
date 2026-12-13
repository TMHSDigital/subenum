package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// failOnConditions are the -fail-on values, in the order a message names
// them (#607).
var failOnConditions = []string{"degraded", "unreliable", "takeover", "internal", "axfr"}

// failOn is the set of -fail-on conditions that end a finished run with
// exitFailOn.
type failOn map[string]bool

// parseFailOn reads a comma-separated -fail-on list; empty entries are
// ignored, so "" is no condition.
func parseFailOn(s string) (failOn, error) {
	set := failOn{}
	for part := range strings.SplitSeq(s, ",") {
		name := strings.ToLower(strings.TrimSpace(part))
		if name == "" {
			continue
		}
		if !slices.Contains(failOnConditions, name) {
			return nil, fmt.Errorf("-fail-on: unknown condition %q (want %s)", part, strings.Join(failOnConditions, ", "))
		}
		set[name] = true
	}
	return set, nil
}

// held describes each condition of c that holds for the run report s, in
// failOnConditions order; nil means none does. degraded holds for any
// verdict worse than complete, unreliable only for unreliable.
func (c failOn) held(s output.Summary) []string {
	var takeover, internal int64
	var axfr []string
	for _, t := range s.Targets {
		takeover += t.Takeover
		internal += t.Internal
		for _, ns := range t.AXFRAllowed {
			axfr = append(axfr, t.Domain+" ("+ns+")")
		}
	}
	rank := scan.VerdictRank(s.Verdict)
	var held []string
	for _, name := range failOnConditions {
		if !c[name] {
			continue
		}
		switch {
		case name == "degraded" && rank >= scan.VerdictRank(scan.VerdictDegraded),
			name == "unreliable" && rank >= scan.VerdictRank(scan.VerdictUnreliable):
			held = append(held, fmt.Sprintf("the verdict is %s (%s)", s.Verdict, s.Reason))
		case name == "takeover" && takeover > 0:
			held = append(held, plural(takeover, "takeover candidate"))
		case name == "internal" && internal > 0:
			held = append(held, plural(internal, "name")+" with an internal address")
		case name == "axfr" && len(axfr) > 0:
			held = append(held, "a zone transfer was allowed: "+strings.Join(axfr, ", "))
		}
	}
	// degraded and unreliable both name the verdict: say it once.
	if len(held) > 1 && held[0] == held[1] {
		held = held[1:]
	}
	return held
}

// plural is "1 thing" or "n things".
func plural(n int64, thing string) string {
	if n == 1 {
		return "1 " + thing
	}
	return fmt.Sprintf("%d %ss", n, thing)
}
