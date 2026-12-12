package report

import (
	"strings"

	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/passive"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// Inputs lowers t's verdict for the candidate inputs that failed (#563): a
// passive source whose lookup failed, or a zone transfer that could not be
// attempted. Their names were never tested, so a name missing from the
// results may still exist: the target is at least degraded, and unreliable
// when it had no candidate at all to test. Call it once the target's
// passes are in t (Sources, Zone, Permutation, PTR), the same way for the
// command line and the TUI.
func Inputs(t *output.TargetSummary) {
	failed := FailedInputs(*t)
	if len(failed) == 0 {
		return
	}
	what := strings.Join(failed, ", ") + " failed"
	noCandidates := t.Total == 0 && t.Processed == 0 && t.PTRNames == 0 &&
		(t.Permutation == nil || t.Permutation.Candidates == 0)
	switch {
	case noCandidates && scan.VerdictRank(t.Verdict) < scan.VerdictRank(scan.VerdictUnreliable):
		t.Verdict, t.Reason = scan.VerdictUnreliable, "no candidates to test: "+what
	case scan.VerdictRank(t.Verdict) < scan.VerdictRank(scan.VerdictDegraded):
		pronoun := "it"
		if len(failed) > 1 {
			pronoun = "they"
		}
		t.Verdict, t.Reason = scan.VerdictDegraded, what+"; the names "+pronoun+" would have given were not tested"
	}
}

// FailedInputs names t's candidate inputs that failed: each passive source
// with an error, then the zone transfer when it could not be attempted.
func FailedInputs(t output.TargetSummary) []string {
	var failed []string
	for _, s := range t.Sources {
		if s.Error != "" {
			label := passive.Labels[s.Name]
			if label == "" {
				label = s.Name
			}
			failed = append(failed, label+" lookup")
		}
	}
	if t.AXFRError != "" {
		failed = append(failed, "zone transfer")
	}
	return failed
}
