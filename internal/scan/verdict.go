package scan

import "fmt"

// Run-quality verdicts, from best to worst (#70).
const (
	VerdictComplete   = "complete"   // every candidate got a definitive answer, or nearly so
	VerdictDegraded   = "degraded"   // usable, but some candidates are unknown
	VerdictUnreliable = "unreliable" // too many failures to trust the absence of a name
)

// degradedFailPercent is the share of failed lookups at which a finished scan
// is degraded. Above reliabilityFailPercent it is unreliable, the same line
// the reliability guard aborts at.
const degradedFailPercent = 1

// VerdictRank orders verdicts so the worst of several can be picked.
func VerdictRank(v string) int {
	switch v {
	case VerdictComplete:
		return 0
	case VerdictDegraded:
		return 1
	}
	return 2
}

// Verdict grades a scan that reached EventDone. interrupted is set when the
// user stopped it (Ctrl+C, SIGTERM), which Stats cannot know.
func (s Stats) Verdict(interrupted bool) (verdict, reason string) {
	processed := s.Sum()
	fails := s.failures()
	detail := fmt.Sprintf("%d of %d lookups failed (timeout %d, refused %d, other %d)",
		fails, processed, s.Timeout, s.Refused, s.Other)
	// A found name whose lookup of a requested type failed may lack records
	// (#357): it lowers the verdict as a failed lookup does, but is not one
	// for the reliability line, since the name did answer.
	unknown := fails + s.Partial
	if s.Partial > 0 {
		detail += fmt.Sprintf(", %d found with a record type unanswered", s.Partial)
	}
	switch {
	case s.Aborted:
		return VerdictUnreliable, "the reliability guard aborted the scan: " + detail
	case processed > 0 && fails*100 > processed*reliabilityFailPercent:
		return VerdictUnreliable, detail
	case interrupted:
		return VerdictDegraded, fmt.Sprintf("interrupted after %d lookups", processed)
	case unknown > 0 && unknown*100 >= processed*degradedFailPercent:
		return VerdictDegraded, detail
	case s.Skipped > 0 && s.Expired:
		return VerdictDegraded, fmt.Sprintf("time budget ({max_duration}) reached; %d candidates not tested", s.Skipped)
	case s.Skipped > 0:
		return VerdictDegraded, fmt.Sprintf("{max_queries} reached; %d candidates not tested", s.Skipped)
	case s.Unfiltered:
		return VerdictDegraded, "the wildcard check failed and {force} scanned without wildcard filtering; results may hold wildcard answers"
	case s.BranchesSkipped > 0:
		return VerdictDegraded, fmt.Sprintf("%d recursive branches not expanded: their wildcard check failed", s.BranchesSkipped)
	case s.FollowDropped > 0:
		return VerdictDegraded, fmt.Sprintf("%d record targets past the first %d not looked up", s.FollowDropped, MaxFollowed)
	case unknown > 0:
		return VerdictComplete, detail + ", under 1%"
	}
	return VerdictComplete, fmt.Sprintf("all %d lookups got a definitive answer", processed)
}
