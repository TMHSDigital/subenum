package subenum

import (
	"context"
	"slices"

	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/libhook"
	"github.com/TMHSDigital/subenum/internal/passes"
	"github.com/TMHSDigital/subenum/internal/ptrpass"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// foundLog is what a scan with Config.PTR found: the names, and the records
// whose addresses the PTR pass looks up.
type foundLog struct {
	names   []string
	records [][]dns.Record
}

// ptrCounts is what Stats says of the PTR pass.
type ptrCounts struct {
	addresses  int64
	candidates int64
	failed     int64 // addresses whose lookup failed (#504)
	expired    bool  // MaxDuration ran out before every address was asked
}

// libTerms name the settings in the pass notices as Config's fields.
var libTerms = passes.Terms{MaxQueries: "MaxQueries", MaxDuration: "MaxDuration", Exclude: "Exclude"}

// passesBefore is what the passes before the PTR pass leave it (#506): the
// names they tested out of MaxQueries, the wildcard check to reuse, and the
// wildcard answers whose addresses belong to no name found.
type passesBefore struct {
	spent        int64
	wildcard     *scan.WildcardCheck
	fingerprints [][]dns.Record
}

// passMayFollow reports whether a pass may follow the one that ended with
// done: it ran to its end, not stopped, failed, aborted or out of time, as
// the command line decides.
func passMayFollow(ctx context.Context, done scan.Event) bool {
	return !done.Stopped && !done.Failed && !done.Stats.Aborted && !done.Stats.Expired && ctx.Err() == nil
}

// ptrPass is Config.PTR's pass, with the command line's code (#436, #476,
// #506): after the scan and any permute pass ran to their end, the PTR
// records of the public addresses found are looked up, and the names under
// the domain they give are scanned as a flat pass, their results sent with
// Sources "ptr". It returns the scan's EventDone with the pass's counts
// added, which is main itself when there was nothing to do.
func ptrPass(ctx context.Context, out chan<- Event, opts scan.Options, main scan.Event, found *foundLog, before passesBefore) (scan.Event, ptrCounts) {
	var counts ptrCounts
	notice := func(text string) {
		forward(ctx, out, Event{Kind: KindNotice, Notice: NoticePTR, Message: "PTR pass: " + text})
	}
	addrs := ptrpass.Addresses(found.records, before.fingerprints...)
	if len(addrs) == 0 {
		notice(passes.PTRNoAddresses)
		return main, counts
	}
	lk := ptrpass.Lookup(ctx, addrs, ptrpass.Options{
		Resolver:    opts.DNSServer,
		Timeout:     opts.Timeout,
		Rate:        opts.Rate,
		Concurrency: opts.Concurrency,
		MaxQueries:  opts.MaxQueries,
		Deadline:    opts.Deadline,
		Exclude:     opts.Exclude,
		Pool:        opts.Pool,
		Attempts:    opts.Attempts,
	})
	counts.addresses, counts.failed, counts.expired = int64(lk.Asked), int64(lk.Failed), lk.Expired
	main.Stats.QueriesSent += lk.Queries
	for _, n := range passes.PTRLookups(libTerms, lk, len(addrs), opts.MaxQueries) {
		notice(n.Text)
	}
	if ctx.Err() != nil {
		return main, counts
	}
	names := ptrpass.Candidates(opts.Domain, lk.Names, opts.Entries, opts.Extra, found.names, opts.Exclude)
	notice(passes.PTRNames(lk, len(names), opts.Domain))
	if len(names) == 0 {
		return main, counts
	}
	// One budget for the scan and its passes (#478).
	left, ok := passes.Remaining(opts.MaxQueries, before.spent)
	if !ok {
		notice(passes.PTRSpent(libTerms, opts.MaxQueries, len(names)))
		// Counted as skipped, as the command line counts them, so
		// Verdict says the budget left names untested (#506).
		main.Total += int64(len(names))
		main.Stats.Skipped += int64(len(names))
		return main, counts
	}
	cfg := passes.Flat(opts.Config, names, left, before.wildcard)
	in := make(chan scan.Event, 64)
	go scan.Run(ctx, cfg, in)
	pass := relay(ctx, out, in, nil, func(scan.Event) []string { return candidates.FromPTR }, nil)
	main.Failed = main.Failed || pass.Failed
	if pass.Stopped {
		// It ended before its candidates: the scan's counts stand.
		return main, counts
	}
	counts.candidates = int64(len(names))
	main.Processed += pass.Processed
	main.Total += pass.Total
	main.Found += pass.Found
	main.Stats = main.Stats.AddCounts(pass.Stats)
	// How the run ended is how its last pass did.
	main.Stats.Aborted, main.Stats.Expired, main.Stats.FinalRate = pass.Stats.Aborted, pass.Stats.Expired, pass.Stats.FinalRate
	return main, counts
}

// permutePass is the command line's -permute pass, for a front end that
// asked for it through libhook (#506): the variants of the scan's names
// (and of the names the sources proposed) that were not tested, scanned as
// a flat pass within what the scan left of MaxQueries, with the scan's
// wildcard check. Its results are sent with Sources "permute" and added to
// found for the PTR pass; its counts, notices and error go to p. It
// returns the pass's EventDone.
func permutePass(ctx context.Context, out chan<- Event, opts scan.Options, main scan.Event, found *foundLog, cands *candidates.Set, p *libhook.Permutation, chain *dns.NSEC3Chain) scan.Event {
	p.Ran = true
	var seeds map[string]struct{}
	if cands != nil {
		seeds = cands.Seeds()
	}
	// The scan's names only: what the pass finds is not permuted again.
	rel, perms, tooLong, capped := passes.Permutations(opts.Domain, found.names, seeds, nil, opts.Entries, opts.Extra)
	// A complete NSEC3 chain lists every name: only the variants it holds
	// can exist (#477, #608).
	all := len(perms)
	perms, narrowed := passes.NSEC3Narrow(ctx, opts.Domain, perms, chain)
	if narrowed {
		p.Notices = append(p.Notices, passes.NSEC3Narrowed(len(perms), all))
	}
	p.Seeds, p.Candidates, p.Capped = len(rel), len(perms), capped
	finish := func(ev scan.Event) scan.Event {
		p.Final, p.Stats = ev, stats(ev.Stats)
		return ev
	}
	if len(perms) == 0 {
		return finish(scan.Event{Kind: scan.EventDone})
	}
	for _, n := range passes.PermutationStart(len(rel), tooLong, capped) {
		p.Notices = append(p.Notices, n.Text)
	}
	left, ok := passes.Remaining(opts.MaxQueries, main.Processed)
	if !ok {
		p.Notices = append(p.Notices, passes.PermutationSpent(libTerms, opts.MaxQueries, len(perms)))
		p.Spent = true
		return finish(passes.Untested(len(perms)))
	}
	cfg := passes.Flat(opts.Config, perms, left, main.WildcardCheck)
	in := make(chan scan.Event, 64)
	go scan.Run(ctx, cfg, in)
	var done scan.Event
	for ev := range in {
		switch ev.Kind {
		case scan.EventDone:
			done = ev
		case scan.EventResult:
			found.names = append(found.names, ev.Result.Subdomain)
			found.records = append(found.records, ev.Result.Records)
			e := translate(ev)
			e.Result.Sources = slices.Clone(candidates.FromPermute)
			forward(ctx, out, e)
		case scan.EventError:
			if ev.Fatal && p.Error == "" {
				p.Error = fieldNames(ev.Message)
			}
		case scan.EventNotice:
			p.Notices = append(p.Notices, fieldNames(ev.Message))
		default:
			forward(ctx, out, translate(ev))
		}
	}
	return finish(done)
}
