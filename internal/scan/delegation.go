package scan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/TMHSDigital/subenum/internal/axfr"
	"github.com/TMHSDigital/subenum/internal/dns"
)

// parentZone checks the delegation of a name whose lookup ended SERVFAIL at
// the target zone's own name servers (#406). A recursive resolver asked
// about a subzone whose every name server is gone answers SERVFAIL rather
// than the delegation, so the name never reaches the dangling-NS hint. The
// zone's servers still hand out the delegation when asked without
// recursion; when the name servers it names do not exist, the name is a
// takeover candidate like any other dangling delegation.
//
// The zone's name servers are looked up once per scan (a scan has one
// zone, its target), with the -axfr lookup. Every query the checks send
// takes a -rate slot and is counted in Stats.QueriesSent, and together they
// stop at Config.MaxQueries.
type parentZone struct {
	cfg Config

	mu        sync.Mutex // guards the lookup: endpoints, err, resolved, tries
	endpoints []string   // where the delegation queries go
	err       string     // why there are none
	resolved  bool       // the lookup is settled: endpoints or a final err
	tries     int        // name server lookups that failed on the network

	checks  atomic.Int64 // names whose delegation was asked for
	queries atomic.Int64 // queries sent: the name server lookups and the delegation queries

	// failMu guards fails: each endpoint's failures in a row. One that
	// failed endpointMaxFails checks in a row is skipped from then on, so
	// a name server that does not answer scanners costs a few timeouts,
	// not one per SERVFAIL name (#483).
	failMu sync.Mutex
	fails  map[string]int

	noticeOnce sync.Once
	deadOnce   sync.Once
	budgetOnce sync.Once
}

// endpointMaxFails is how many checks in a row an endpoint may fail before
// the scan stops asking it (#483).
const endpointMaxFails = 2

// alive reports whether ep is still asked.
func (p *parentZone) alive(ep string) bool {
	p.failMu.Lock()
	defer p.failMu.Unlock()
	return p.fails[ep] < endpointMaxFails
}

// record notes whether a check of ep failed: a failure adds to its run, an
// answer ends it.
func (p *parentZone) record(ep string, failed bool) {
	p.failMu.Lock()
	defer p.failMu.Unlock()
	if p.fails == nil {
		p.fails = map[string]int{}
	}
	if failed {
		p.fails[ep]++
	} else {
		p.fails[ep] = 0
	}
}

// newParentZone returns the checker for cfg's scan, or nil when the scan
// cannot use one: simulated or hooked lookups, NS not among the types, or
// checks turned off.
func newParentZone(cfg Config) *parentZone {
	if !cfg.live() || !slices.Contains(cfg.Types, "NS") || cfg.NoParentChecks {
		return nil
	}
	return &parentZone{cfg: cfg}
}

// nameServerTries is how many times a name server lookup that failed on
// the network is tried, one check after another, before the checks give up
// (#482). An answer, even one with no name servers, settles it at once.
const nameServerTries = 3

// servers looks up the zone's name servers, once it succeeds or gives a
// definite answer. retry is set when this lookup failed on the network and
// the next check will try again: the caller skips this check quietly.
func (p *parentZone) servers(ctx context.Context) (endpoints []string, errMsg string, retry bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.resolved {
		return p.endpoints, p.err, false
	}
	cfg := p.cfg
	if cfg.ZoneServer != "" {
		// A lab: its server answers for the zone, whatever name servers
		// the scenario lists, or none.
		p.endpoints, p.resolved = []string{cfg.ZoneServer}, true
		return p.endpoints, "", false
	}
	servers, queries, err := axfr.NameServers(ctx, cfg.Resolver, cfg.Domain, axfr.Options{Timeout: cfg.Timeout, Skip: cfg.scope.excluded})
	p.queries.Add(queries)
	if err != nil {
		// A timeout or an unreachable resolver may pass: one is not
		// allowed to turn the checks off for the rest of the scan (#482).
		if ctx.Err() != nil {
			return nil, err.Error(), true
		}
		p.tries++
		if errors.Is(err, axfr.ErrLookupFailed) && p.tries < nameServerTries {
			return nil, err.Error(), true
		}
		p.err, p.resolved = err.Error(), true
		return nil, p.err, false
	}
	port := cmp.Or(cfg.zonePort, "53")
	for _, ns := range servers {
		for _, addr := range ns.Addrs {
			if ep := net.JoinHostPort(addr, port); !slices.Contains(p.endpoints, ep) {
				p.endpoints = append(p.endpoints, ep)
			}
		}
	}
	p.resolved = true
	return p.endpoints, p.err, false
}

// overBudget reports whether the checks have used up Config.MaxQueries.
func (p *parentZone) overBudget() bool {
	return p.cfg.MaxQueries > 0 && p.queries.Load() >= int64(p.cfg.MaxQueries)
}

// budgetSpent is overBudget, saying once through notice that the checks
// stopped there, so a missing dangling-NS hint is not read as a check that
// found nothing (#605).
func (p *parentZone) budgetSpent(notice func(string)) bool {
	if !p.overBudget() {
		return false
	}
	p.budgetOnce.Do(func() {
		notice(fmt.Sprintf("delegation checks stopped: {max_queries} %d reached; later names that fail with SERVFAIL are not checked for a dangling delegation", p.cfg.MaxQueries))
	})
	return true
}

// delegation asks the zone's name servers which name servers name is
// delegated to, in turn until one answers, and returns them as NS records;
// nil when none answered or the name is not delegated. notice reports, once,
// why no check could be made.
func (p *parentZone) delegation(ctx context.Context, name string, notice func(string)) []dns.Record {
	cfg := p.cfg
	if cfg.scope.excluded(name) || cfg.pastDeadline() || ctx.Err() != nil || p.budgetSpent(notice) {
		return nil
	}
	endpoints, errMsg, retry := p.servers(ctx)
	if retry {
		return nil
	}
	if errMsg != "" {
		if ctx.Err() == nil {
			p.noticeOnce.Do(func() {
				notice(fmt.Sprintf("cannot ask the name servers of %s about names that failed with SERVFAIL: %s", cfg.Domain, errMsg))
			})
		}
		return nil
	}
	live := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		if p.alive(ep) {
			live = append(live, ep)
		}
	}
	if len(live) == 0 {
		p.deadOnce.Do(func() {
			notice(fmt.Sprintf("the name servers of %s stopped answering delegation checks; names that fail with SERVFAIL are no longer checked", cfg.Domain))
		})
		return nil
	}
	p.checks.Add(1)
	logf := cfg.logf()
	for _, ep := range live {
		if ctx.Err() != nil || p.budgetSpent(notice) {
			return nil
		}
		hosts, sent, err := dns.AskDelegation(ctx, ep, name, cfg.Timeout)
		p.queries.Add(int64(sent))
		if err != nil {
			if ctx.Err() == nil {
				p.record(ep, true)
			}
			if logf != nil {
				logf("[delegation] %s: asking %s: %v", name, ep, err)
			}
			continue
		}
		p.record(ep, false)
		if logf != nil {
			logf("[delegation] %s: %s delegates it to [%s]", name, ep, strings.Join(hosts, " "))
		}
		var records []dns.Record
		for _, h := range hosts {
			records = append(records, dns.Record{Type: "NS", Value: h})
		}
		return records
	}
	return nil
}

// danglingDelegation reports, for a name whose lookup ended SERVFAIL (an
// Other outcome), the NS records of its delegation when the zone's name
// servers delegate it to a name server that does not exist. Those targets
// are resolved through the trusted resolver, by the takeover cache, as the
// dangling-NS hint of any result is (#194).
func (s *scanState) danglingDelegation(ctx context.Context, name string) ([]dns.Record, bool) {
	if s.parent == nil {
		return nil, false
	}
	records := s.parent.delegation(ctx, name, func(msg string) {
		s.events <- Event{Kind: EventNotice, Notice: NoticeSkip, Message: msg}
	})
	if len(records) == 0 {
		return nil, false
	}
	if s.cfg.takeover.Hint(ctx, s.cfg.lookup(nil), records) != dns.DanglingNS {
		return nil, false
	}
	return records, true
}
