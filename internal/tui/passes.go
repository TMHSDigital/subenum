package tui

import (
	"context"
	"fmt"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/TMHSDigital/subenum/internal/axfr"
	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/passes"
	"github.com/TMHSDigital/subenum/internal/passive"
	"github.com/TMHSDigital/subenum/internal/ptrpass"
	"github.com/TMHSDigital/subenum/internal/report"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// The Sources and Permute fields run around the scan, as -sources and
// -permute do on the command line (#274): the passive sources are asked
// while the wordlist loads, and the permutation pass is a second scan after
// the main one.

// sourceLookup is one passive source's answer for the scan's domain.
type sourceLookup struct {
	passive.Lookup
	added int // names that were not candidates already
}

// fetchSources asks every source for the domain's names at once, with the
// command line's code (#355). A failed lookup is reported on the scan
// screen; the scan goes on without its names.
func fetchSources(ctx context.Context, domain string, sources []string, o Options) []sourceLookup {
	opts := passive.Options{
		UserAgent: passive.UserAgent("subenum/" + o.Version),
		BaseURLs:  o.SourceURLs,
	}
	// The form admitted only known names.
	lookups := passive.FetchAll(ctx, sources, opts, domain)
	res := make([]sourceLookup, len(lookups))
	for i, l := range lookups {
		res[i].Lookup = l
	}
	return res
}

// scanStage is the pass of a scan that is running or being prepared.
type scanStage int

const (
	stageMain    scanStage = iota
	stagePermute           // the permutation pass, from the main pass's end (#274)
	stagePTR               // the PTR pass: its lookups, then the scan of the names they gave (#476)
)

// ptrPass is the PTR pass of a scan with PTR Lookups on, as -ptr's on the
// command line (#436, #476).
type ptrPass struct {
	addresses  int        // addresses looked up
	failed     int        // of those, the ones whose lookup failed (#504)
	queries    int64      // PTR queries sent, retries included
	candidates int        // names the answers gave that were to be tested
	expired    bool       // Max Duration ran out before every address was looked up
	done       bool       // the scan of the candidates ran and reported its counts
	final      scan.Event // its last event, when done
}

// summarize adds the pass to the target's summary with the command line's
// code (#476). errText is the scan's first error, if any.
func (p *ptrPass) summarize(t *output.TargetSummary, interrupted bool, errText string) {
	if p == nil {
		return
	}
	pass := report.PTRPass{Addresses: p.addresses, Queries: p.queries, Candidates: p.candidates, Expired: p.expired, Failed: p.failed, Failure: errText}
	if p.done {
		pass.Final = &p.final
	}
	report.PTR(t, pass, interrupted, settingLabel)
}

// ptrReadyMsg carries what the PTR pass's lookups gave.
type ptrReadyMsg struct {
	addresses  int             // public addresses the scan found
	lookups    ptrpass.Lookups // how looking them up went
	candidates []string        // the names to test: new, in scope, under the domain
}

// permutationPass is the second pass of a scan with Permute on.
type permutationPass struct {
	seeds      int
	candidates int
	found      int
	done       bool       // the pass ran and reported its counts
	final      scan.Event // its last event, when done
}

// unfinished reports whether there were candidates the pass did not get
// through: the user aborted before it, or it failed before testing them.
func (p *permutationPass) unfinished() bool {
	return p != nil && p.candidates > 0 && !p.done
}

// summarize adds the pass to the target's summary with the command line's
// code (#298, #347). errText is the scan's first error, if any.
func (p *permutationPass) summarize(t *output.TargetSummary, interrupted bool, errText string) {
	if p == nil {
		return
	}
	pass := report.PermutationPass{Seeds: p.seeds, Candidates: p.candidates, Found: p.found, Failure: errText}
	if p.done {
		pass.Final = &p.final
	}
	report.Permutation(t, pass, interrupted, settingLabel)
}

// permutationReadyMsg carries the permutation pass's candidates.
type permutationReadyMsg struct {
	seeds      int
	candidates []string
	tooLong    int    // candidates dropped: their full name would pass 253 characters
	capped     bool   // the candidates stopped at candidates.MaxPermutations (#472)
	narrowed   string // a complete NSEC3 chain narrowed the candidates: the notice that says so (#608)
}

// permutationCmd builds the permutation pass's candidates in a tea.Cmd
// goroutine, with the command line's code (#347). The seeds are the names the
// main pass found and the ones the sources proposed; candidates that are
// entries or seeds already are left out, so nothing is queried twice, and no
// map as large as the wordlist is built (#321).
//
// A complete NSEC3 chain narrows them to the ones it holds, as on the
// command line (#477, #608); chain is nil without NSEC3 Collect. The
// hashing is bounded by its own budget, as the candidates are by
// candidates.MaxPermutations.
func permutationCmd(domain string, entries, extra, found []string, cands *candidates.Set, chain *dns.NSEC3Chain) tea.Cmd {
	return func() tea.Msg {
		var seeds map[string]struct{}
		if cands != nil {
			seeds = cands.Seeds()
		}
		rel, perms, tooLong, capped := passes.Permutations(domain, found, seeds, nil, entries, extra)
		if len(rel) == 0 {
			return permutationReadyMsg{}
		}
		msg := permutationReadyMsg{seeds: len(rel), tooLong: tooLong, capped: capped}
		all := len(perms)
		if kept, narrowed := passes.NSEC3Narrow(context.Background(), domain, perms, chain); narrowed {
			perms, msg.narrowed = kept, passes.NSEC3Narrowed(len(kept), all)
		}
		msg.candidates = perms
		return msg
	}
}

// zoneAnswer is what the Zone Transfer, NSEC Walk and NSEC3 Collect fields
// got from the domain's name servers before the scan (#418, #608).
type zoneAnswer struct {
	axfr.Result
	notes     []string // the attempt's findings and warnings, for the scan screen
	addedAXFR int      // transferred names that were not candidates already
	addedNSEC int      // walked names that were not candidates already
	// What the NSEC3 chain held of the candidates, as -nsec3-collect
	// matches them (#608): their root indexes, tested first, and the notes
	// that say so.
	first      []int
	matchNotes []string
}

// askZone asks the domain's name servers for a zone transfer, walks a
// plain-NSEC zone, or both, with the command line's code and bounds (#418).
// Name servers and names out of scope are neither asked nor returned (#372);
// the walk is paced by Rate, sends at most Max Queries and stops at
// deadline (zero for none).
func askZone(ctx context.Context, vals formValues, o Options, deadline time.Time) zoneAnswer {
	var z zoneAnswer
	var mu sync.Mutex
	info := func(format string, a ...any) {
		mu.Lock()
		z.notes = append(z.notes, fmt.Sprintf(format, a...))
		mu.Unlock()
	}
	ask := axfr.Ask{
		Transfer: vals.axfr,
		Walk:     vals.nsecWalk,
		Collect:  vals.nsec3Collect,
		Resolver: vals.DNSServer,
		Server:   vals.ZoneServer, // a lab's server answers for every name server (#528)
		Port:     o.TransferPort,
		Timeout:  vals.Timeout,
		// The walk's bounds, as on the command line (#472).
		MaxQueries: vals.MaxQueries,
		Rate:       vals.Rate,
		Attempts:   vals.Attempts,
		Deadline:   deadline,
		Skip:       scan.Excluder(vals.Exclude),
		Info:       info,
	}
	r := axfr.Try(ctx, vals.Domain, ask.Options())
	mu.Lock()
	defer mu.Unlock()
	z.Result = r
	if r.Err != "" {
		z.notes = append(z.notes, fmt.Sprintf("Warning: %s; scanning %s without %s", r.Err, vals.Domain, ask.Without()))
	}
	return z
}
