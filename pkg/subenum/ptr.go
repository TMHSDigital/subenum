package subenum

import (
	"context"
	"fmt"

	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/dns"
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

// ptrPass is Config.PTR's pass, with the command line's code (#436, #476):
// after a scan that ran to its end, the PTR records of the public addresses
// found are looked up, and the names under the domain they give are scanned
// as a flat pass, their results sent with Sources "ptr". It returns the
// scan's EventDone with the pass's counts added, which is main itself when
// there was nothing to do.
func ptrPass(ctx context.Context, out chan<- Event, opts scan.Options, main scan.Event, found *foundLog) (scan.Event, ptrCounts) {
	var counts ptrCounts
	if main.Stopped || main.Failed || main.Stats.Aborted || main.Stats.Expired || ctx.Err() != nil {
		return main, counts
	}
	addrs := ptrpass.Addresses(found.records, main.Stats.Fingerprint)
	if len(addrs) == 0 {
		return main, counts
	}
	notice := func(format string, a ...any) {
		forward(ctx, out, Event{Kind: KindNotice, Notice: NoticePTR, Message: fmt.Sprintf(format, a...)})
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
	counts.addresses, counts.failed = int64(lk.Asked), int64(lk.Failed)
	main.Stats.QueriesSent += lk.Queries
	if lk.Capped > 0 {
		notice("PTR pass: MaxQueries of %d left %d addresses unasked", opts.MaxQueries, lk.Capped)
	}
	if lk.Failed > 0 {
		notice("PTR pass: %s", ptrpass.FailedNote(int64(lk.Failed), int64(lk.Asked)))
	}
	if lk.Expired {
		counts.expired = true
		notice("PTR pass: MaxDuration ran out after %d of %d addresses", lk.Asked, len(addrs))
	}
	if ctx.Err() != nil {
		return main, counts
	}
	names := ptrpass.Candidates(opts.Domain, lk.Names, opts.Entries, opts.Extra, found.names, opts.Exclude)
	if len(names) == 0 {
		return main, counts
	}

	cfg := opts.Config
	cfg.Entries, cfg.Extra, cfg.RecursiveEntries = names, nil, nil
	// One level deep, and nothing followed: the pass tests what the PTR
	// records named, as the command line's does.
	cfg.Recursive, cfg.Depth, cfg.FollowRecords = false, 1, false
	// The scan already checked the domain for a wildcard (#464).
	cfg.WildcardCheck = main.WildcardCheck
	if opts.MaxQueries > 0 {
		// One budget for the scan and the pass.
		left := opts.MaxQueries - int(stats(main.Stats).Total())
		if left <= 0 {
			notice("PTR pass: MaxQueries of %d was spent by the scan; %d names the PTR records gave were not tested", opts.MaxQueries, len(names))
			// Counted as skipped, as the command line counts them, so
			// Verdict says the budget left names untested (#506).
			main.Total += int64(len(names))
			main.Stats.Skipped += int64(len(names))
			return main, counts
		}
		cfg.MaxQueries = left
	}
	in := make(chan scan.Event, 64)
	go scan.Run(ctx, cfg, in)
	pass := relay(ctx, out, in, nil, func(scan.Event) []string { return candidates.FromPTR })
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
