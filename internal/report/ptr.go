package report

import (
	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// PTRReason starts a target's verdict reason when the verdict is the -ptr
// pass's (#436).
const PTRReason = "PTR pass: "

// PTRPass is how a target's -ptr pass went, for PTR.
type PTRPass struct {
	Addresses  int   // addresses looked up
	Queries    int64 // PTR queries sent, retries included
	Candidates int   // names the answers gave that were to be tested
	Expired    bool  // the time budget ran out before every address was looked up
	// Final is the last event of the scan of the candidates when it ran and
	// reported its counts; nil when there were none or it did not get
	// through them.
	Final *scan.Event
	// Failure says why a scan that did not report its counts stopped; empty
	// means it did not run to completion.
	Failure string
}

// PTR adds a target's -ptr pass to t, the same way for the command line and
// the TUI (#476): its counts and queries, and its verdict when that is worse
// than the target's. A pass with names to test that never reported its
// counts, or one that ran out of its time budget, makes the target at least
// degraded. interrupted is whether the run was interrupted; name renders
// the settings a reason names.
func PTR(t *output.TargetSummary, p PTRPass, interrupted bool, name func(scan.Setting) string) {
	t.PTRAddresses, t.PTRQueries, t.PTRNames = p.Addresses, p.Queries, p.Candidates
	t.QueriesSent += p.Queries
	switch {
	case p.Final != nil:
		final := p.Final
		t.QueriesSent += final.Stats.QueriesSent
		t.PTRProcessed = final.Processed
		// Its results count toward the target's takeover and internal
		// totals like the main pass's (#458).
		t.Takeover += final.Stats.Takeover
		t.Internal += final.Stats.Internal
		if verdict, reason := final.Stats.Verdict(interrupted); scan.VerdictRank(verdict) > scan.VerdictRank(t.Verdict) {
			t.Verdict, t.Reason = verdict, PTRReason+scan.Render(reason, name)
		}
	case p.Candidates > 0 && scan.VerdictRank(t.Verdict) < scan.VerdictRank(scan.VerdictDegraded):
		failure := p.Failure
		if failure == "" {
			failure = "it did not run to completion"
		}
		t.Verdict, t.Reason = scan.VerdictDegraded, PTRReason+failure
	}
	if p.Expired && scan.VerdictRank(t.Verdict) < scan.VerdictRank(scan.VerdictDegraded) {
		t.Verdict, t.Reason = scan.VerdictDegraded, PTRReason+scan.Render("{max_duration} ran out before every address was looked up", name)
	}
}
