package cli

import (
	"context"
	"strings"

	"github.com/TMHSDigital/subenum/internal/checkpoint"
	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/passes"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// permutationResult is the second-pass part of a target's result (#72).
type permutationResult struct {
	seeds      int
	candidates int
	found      int
	pass       targetResult
}

// permuteInput is what a target's -permute pass starts from.
type permuteInput struct {
	target       string
	entries      []string            // the target's wordlist entries, not permuted again
	extra        []string            // the names the sources added, not permuted again either (#365)
	found        []string            // the main pass's names
	seeds        map[string]struct{} // -seeds names, and -ct names under target
	words        []string            // -permute-w words; nil means the built-in list (#376)
	prev         *resumePass         // the pass's state from an interrupted run, if it had started
	spent        int64               // names the target's main pass tested, out of -max-queries (#478)
	restoredHits int                 // permutation results that run already found
	wildcard     *scan.WildcardCheck // the main pass's wildcard check, reused (#464)
	nsec3        *dns.NSEC3Chain     // -nsec3-collect's chain: a complete one narrows the candidates (#477)
}

// mainPassNames returns the names of a target's results that the main pass
// found, leaving out permutation hits and -ptr hits (#436): they are the
// -permute seeds, which a resumed pass must rebuild identically.
func mainPassNames(results []output.Result) []string {
	names := make([]string, 0, len(results))
	for _, r := range results {
		if !r.Permutation && !ptrHit(r) {
			names = append(names, r.Subdomain)
		}
	}
	return names
}

// recordTargets returns the CNAME, MX, NS and HTTPS (#438) targets of
// results that are not results themselves, for a resumed -follow-records
// scan to queue again (#432). The scan keeps the ones under its target and
// in scope.
func recordTargets(results []output.Result) []string {
	found := make(map[string]bool, len(results))
	for _, r := range results {
		found[strings.ToLower(r.Subdomain)] = true
	}
	var out []string
	for _, r := range results {
		for _, rec := range r.Records {
			if name, ok := dns.RecordTarget(rec); ok && !found[name] {
				found[name] = true // once
				out = append(out, name)
			}
		}
	}
	return out
}

// finishedPermutation is the -permute pass of a target finished before the
// interrupt, rebuilt from the state without scanning: the same seeds and
// candidates runPermutationPass would count, and the saved pass (#315).
func finishedPermutation(ctx context.Context, p permuteInput) *permutationResult {
	rel, perms, _, _ := passes.Permutations(p.target, p.found, p.seeds, p.words, p.entries, p.extra)
	if len(rel) == 0 {
		return nil
	}
	perms, _ = passes.NSEC3Narrow(ctx, p.target, perms, p.nsec3)
	res := &permutationResult{seeds: len(rel), candidates: len(perms), found: p.restoredHits}
	if p.prev != nil {
		res.pass = targetResult{done: true, final: p.prev.Event()}
	}
	return res
}

// runPermutationPass scans the permutations of a target's found names as a
// second, fully guarded scan (preflight, wildcard filtering, -rate,
// -max-queries, -exclude). Candidates already in the wordlist or found are
// skipped, so nothing is queried twice. It returns nil when there was
// nothing to permute.
//
// found must be the main pass's names only: they decide the candidate list,
// which a resumed pass has to rebuild identically.
func runPermutationPass(ctx context.Context, s *session, p permuteInput) *permutationResult {
	out, target := s.out, p.target
	rel, perms, tooLong, capped := passes.Permutations(target, p.found, p.seeds, p.words, p.entries, p.extra)
	if len(rel) == 0 {
		return nil
	}
	// A complete NSEC3 chain without opt-out lists every name the zone
	// holds: only the variants it holds can exist (#477).
	all := len(perms)
	perms, narrowed := passes.NSEC3Narrow(ctx, target, perms, p.nsec3)
	if narrowed {
		out.Info("Permutation pass for %s: %s", target, passes.NSEC3Narrowed(len(perms), all))
	}
	res := &permutationResult{seeds: len(rel), candidates: len(perms), found: p.restoredHits}
	if len(perms) == 0 {
		return res
	}
	for _, n := range passes.PermutationStart(len(rel), tooLong, capped) {
		out.Info("Permutation pass for %s: %s", target, n.Text)
	}

	// The pass is one level deep: under -recursive, children of a found
	// permutation would otherwise be built from the candidate list itself,
	// giving names such as <candidate>.api-dev.<target>, and multiply the
	// pass past the recursion ceiling (#111).
	// -max-queries is one budget for the target's passes (#478): this one
	// gets what the main pass left.
	pass := scanPass{domain: target, entries: perms, flat: true, wildcard: p.wildcard}
	spent := p.spent
	if p.prev != nil {
		spent += p.prev.Processed
	}
	left, ok := remainingBudget(s.f.maxQueries, spent)
	switch {
	case !ok && p.prev != nil:
		out.Info("Permutation pass for %s: the -max-queries budget of %d was spent before the run stopped", target, s.f.maxQueries)
		res.pass = targetResult{done: true, final: p.prev.Event()}
		return res
	case !ok:
		out.Info("Permutation pass for %s: %s", target, passes.PermutationSpent(cliTerms, s.f.maxQueries, len(perms)))
		res.pass = untestedPass(len(perms))
		return res
	}
	pass.maxQueries = left
	if p.prev != nil {
		// A copy: the saved state keeps its pending names should this pass
		// stop before it reports (#315).
		prev := *p.prev
		p.prev = &prev
		pass.resumeFrom = prev.RootDone
		handOverPending(&prev, &pass, s.f.retryIncon)
		out.Info("Resuming the permutation pass for %s at candidate %d of %d", target, prev.RootDone, len(perms))
	} else {
		out.Info("Permutation pass for %s: %s", target, passes.PermutationRun(len(perms), len(rel)))
	}
	var refound refoundCount
	res.pass, refound = s.runPass(ctx, pass, func(ev scan.Event) {
		res.found++
		s.emitPermutation(ev)
	})
	if p.prev != nil && res.pass.done {
		res.pass.final = p.prev.Merge(res.pass.final)
	}
	if refound.Names() > 0 {
		res.found -= int(refound.Names())
		if res.pass.done {
			res.pass.final = checkpoint.WithoutRefound(res.pass.final, refound)
		}
	}
	return res
}
