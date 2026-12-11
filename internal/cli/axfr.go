package cli

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/TMHSDigital/subenum/internal/axfr"
	"github.com/TMHSDigital/subenum/internal/dns"
)

// heldLines keeps Info lines to print later, so work that runs alongside
// other work prints in the order it would have run in (#365). It is safe
// for concurrent use.
type heldLines struct {
	mu    sync.Mutex
	lines []string
}

// Info holds one formatted line.
func (h *heldLines) Info(format string, a ...any) {
	h.mu.Lock()
	h.lines = append(h.lines, fmt.Sprintf(format, a...))
	h.mu.Unlock()
}

// replay prints the held lines through info, in order, and forgets them.
func (h *heldLines) replay(info func(string, ...any)) {
	h.mu.Lock()
	lines := h.lines
	h.lines = nil
	h.mu.Unlock()
	for _, line := range lines {
		info("%s", line)
	}
}

// targetAXFR is a target's zone transfer attempt (#85).
type targetAXFR struct {
	names   []string   // relative to the target, from every transfer that succeeded
	allowed []string   // name servers that allowed the transfer: a misconfiguration
	tried   int        // name server addresses asked
	denial  dns.Denial // how the zone proves a name does not exist; "" when no server answered the probe (#234)
	queries int64      // DNS queries sent: the NS and address lookups, the denial probe, and one per transfer
	done    bool       // the attempt ran (it may have found nothing)
	err     string     // why no transfer could be attempted, such as a failed NS lookup

	walked   []string // relative to the target, from an -nsec-walk (#437)
	walkStop string   // why the walk stopped early or did not run
	// A walk a network failure ended can go on in a resumed run (#482):
	// walkResume is where from, and walkedLate what resumed runs listed
	// that way, kept apart because those names are candidates after every
	// other one, so the positions an interrupted scan saved stay put.
	walkResume string
	walkedLate []string

	// -nsec3-collect (#477): the chain gathered, why it stopped or did not
	// run, and how many candidates it holds (filled in by prepareTarget).
	chain       *dns.NSEC3Chain
	collectStop string
	matched     int
}

// result is a as the library's axfr.Result, for report.Zone (#474).
func (a targetAXFR) result() axfr.Result {
	return axfr.Result{Names: a.names, Allowed: a.allowed, Tried: a.tried, Denial: a.denial, Queries: a.queries, Err: a.err,
		Walked: a.allWalked(), WalkStop: a.walkStop}
}

// allWalked returns every name the target's NSEC walks listed, sorted.
func (a targetAXFR) allWalked() []string {
	if len(a.walkedLate) == 0 {
		return a.walked
	}
	all := append(slices.Clone(a.walked), a.walkedLate...)
	slices.Sort(all)
	return all
}

// zoneTransfer tries a full zone transfer of target from each of its name
// servers, found through the trusted resolver, with the library's shared
// implementation (#314), and with -nsec-walk walks a plain-NSEC zone (#437);
// -nsec-walk alone skips the transfers. A resumed run reuses the names the
// interrupted run got, so its candidate list matches. Name servers skip
// rules out of scope are neither resolved nor contacted (#372), and the walk
// neither returns nor asks about names it rules out. deadline is when
// -max-duration runs out (zero for none).
func zoneTransfer(ctx context.Context, f cliFlags, attempts int, port, target string, saved *resumeTarget, info func(string, ...any), skip func(string) bool, deadline time.Time) targetAXFR {
	if saved != nil && saved.AXFRDone {
		res := targetAXFR{names: saved.AXFR, allowed: saved.AXFRServers, denial: dns.Denial(saved.Denial), done: true,
			walked: saved.NSEC, walkStop: saved.NSECStop, walkResume: saved.NSECResume, walkedLate: saved.NSECLate}
		// A walk a network failure or the time budget ended goes on from where it stopped (#538),
		// while the main pass can still test what it lists (#482).
		if f.nsecWalk && saved.NSECResume != "" && !saved.Done && !saved.MainDone {
			resumeWalk(ctx, f, attempts, port, target, &res, info, skip, deadline)
		}
		if f.nsec3Collect && !saved.Done {
			// The chain is not saved: a resumed run gathers it again, as
			// -ptr looks its addresses up again (#477).
			ask := zoneAsk(f, attempts, port, info, skip, deadline)
			ask.Transfer, ask.Walk = false, false
			r := axfr.Try(ctx, target, ask.Options())
			res.chain, res.collectStop = r.Chain, r.CollectStop
			res.queries += r.Queries
		}
		return res
	}
	if saved != nil && saved.Done {
		return targetAXFR{} // finished before the interrupt: not scanned again (#315)
	}
	ask := zoneAsk(f, attempts, port, info, skip, deadline)
	r := axfr.Try(ctx, target, ask.Options())
	res := targetAXFR{names: r.Names, allowed: r.Allowed, tried: r.Tried, denial: r.Denial, queries: r.Queries, done: true, err: r.Err,
		walked: r.Walked, walkStop: r.WalkStop, walkResume: r.WalkResume, chain: r.Chain, collectStop: r.CollectStop}
	if r.Err != "" {
		flag := "-axfr"
		switch {
		case f.axfr:
		case f.nsecWalk:
			flag = "-nsec-walk"
		default:
			flag = "-nsec3-collect"
		}
		info("Warning: %s: %s; scanning %s without %s", flag, r.Err, target, ask.Without())
		return res
	}
	if f.axfr && len(r.Allowed) == 0 && f.verbose && ctx.Err() == nil {
		info("-axfr: no name server of %s allowed a zone transfer (%d addresses asked)", target, r.Tried)
	}
	return res
}

// zoneAsk is the request -axfr and -nsec-walk make of a target's name
// servers, with the run's bounds. attempts is the run's resolved -attempts
// (the deprecated -retries included), the same count its lookups use: the
// raw flag values can both be set, by the command line and the config file
// or environment, and only one of them counts (#538).
func zoneAsk(f cliFlags, attempts int, port string, info func(string, ...any), skip func(string) bool, deadline time.Time) axfr.Ask {
	ask := axfr.Ask{
		Transfer: f.axfr, // -nsec-walk alone asks for no transfer
		Walk:     f.nsecWalk,
		Collect:  f.nsec3Collect,
		Resolver: f.dnsServer,
		Port:     port,
		Timeout:  time.Duration(f.timeoutMs) * time.Millisecond,
		// The walk's queries are paced by -rate and count against
		// -max-queries; it stops when -max-duration runs out, and a dropped
		// packet need not end it (#482).
		MaxQueries: f.maxQueries,
		Rate:       f.rate,
		Attempts:   max(attempts, 1),
		Deadline:   deadline,
		Skip:       skip,
		Info:       info,
	}
	if f.verbose {
		ask.Debug = info
	}
	if f.simZone != "" {
		// Lab mode: the lab server answers for every name server, so the
		// transfer never leaves the machine (#434).
		ask.Server = f.dnsServer
	}
	return ask
}

// resumeWalk goes on with the NSEC walk an interrupted run left at
// res.walkResume after a network failure (#482). What it lists that the
// earlier walks did not joins res.walkedLate, and its outcome replaces the
// saved stop reason. The transfers are not asked for again. When the name
// servers cannot be reached this time either, res keeps its resume point
// for the next run.
func resumeWalk(ctx context.Context, f cliFlags, attempts int, port, target string, res *targetAXFR, info func(string, ...any), skip func(string) bool, deadline time.Time) {
	ask := zoneAsk(f, attempts, port, info, skip, deadline)
	ask.Transfer, ask.WalkAfter = false, res.walkResume
	info("Resuming the NSEC walk of %s after %s (the interrupted run's walk stopped: %s)", target, res.walkResume, res.walkStop)
	r := axfr.Try(ctx, target, ask.Options())
	res.queries = r.Queries
	if r.Err != "" || r.Denial != dns.DenialNSEC {
		info("Warning: -nsec-walk: could not resume the walk of %s; scanning the names listed before", target)
		return
	}
	have := make(map[string]bool, len(res.walked)+len(res.walkedLate))
	for _, n := range res.walked {
		have[n] = true
	}
	for _, n := range res.walkedLate {
		have[n] = true
	}
	for _, n := range r.Walked {
		if !have[n] {
			res.walkedLate = append(res.walkedLate, n)
		}
	}
	res.walkStop, res.walkResume = r.WalkStop, r.WalkResume
}
