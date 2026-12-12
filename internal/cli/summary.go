package cli

import (
	"encoding/hex"
	"time"

	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/report"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// buildSummary assembles the run-quality report (#70) from each target's
// status and result. The overall verdict is the worst target verdict.
func buildSummary(s *session, elapsed time.Duration) output.Summary {
	f := s.f
	summaries := make([]output.TargetSummary, 0, len(s.targets))
	for i, domain := range s.targets {
		summaries = append(summaries, targetSummary(domain, s.status[i], s.results[i]))
	}
	return report.Build(report.Run{
		Version:   resolveVersion(),
		Started:   s.started,
		Simulated: f.testMode,
		Seed:      f.seed,
		Resolver:  dns.DisplayServer(f.dnsServer),
		Zone:      f.simZone,
		RateLimit: f.rate,
	}, summaries, s.in.pool, elapsed)
}

func targetSummary(domain string, status report.Status, res targetResult) output.TargetSummary {
	t := report.Target(domain, status, res.err, res.done, res.final, scan.FlagName)
	report.Sources(&t, res.sources, res.foundBy)
	report.Zone(&t, res.axfr.result(), res.foundBy)
	t.RecordsFound = res.foundBy[candidates.Records]
	t.PTRFound = res.foundBy[candidates.PTR]
	if p := res.permutation; p != nil && res.done && status != report.StatusNotRun && status != report.StatusSkipped {
		pass := report.PermutationPass{Seeds: p.seeds, Candidates: p.candidates, Found: p.found, Failure: p.pass.err}
		if p.pass.done {
			pass.Final = &p.pass.final
		}
		report.Permutation(&t, pass, status == report.StatusInterrupted, scan.FlagName)
		if res.permuteOnly && pass.Final != nil {
			// With no main pass, the pass is the target's whole scan, so its
			// verdict and reason are the target's even when they tie (#376).
			verdict, reason := pass.Final.Stats.Verdict(status == report.StatusInterrupted)
			t.Verdict, t.Reason = verdict, report.PermutationReason+scan.Render(reason, scan.FlagName)
		}
	}
	if p := res.ptr; p != nil {
		ptrSummary(&t, p, status == report.StatusInterrupted)
	}
	t.Lab = res.lab
	if a := res.axfr; a.chain != nil || a.collectStop != "" {
		n := &output.NSEC3Summary{Matched: a.matched, Found: res.foundBy[candidates.NSEC3], Stop: a.collectStop}
		if c := a.chain; c != nil {
			n.Hashes, n.Complete, n.Queries = len(c.Hashes), c.Complete, c.Queries
			n.Iterations, n.Salt, n.OptOut = int(c.Params.Iterations), hex.EncodeToString(c.Params.Salt), c.Params.OptOut
		}
		t.NSEC3 = n
	}
	report.Inputs(&t)
	return t
}

// ptrSummary adds a target's -ptr pass to t with the code the TUI shares
// (report.PTR, #476).
func ptrSummary(t *output.TargetSummary, p *ptrResult, interrupted bool) {
	pass := report.PTRPass{Addresses: p.addresses, Queries: p.queries, Candidates: p.candidates, Expired: p.expired, Failed: p.failed, Failure: p.pass.err}
	if p.pass.done {
		pass.Final = &p.pass.final
	}
	report.PTR(t, pass, interrupted, scan.FlagName)
}
