package subenum_test

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/pkg/subenum"
)

// reverseZone answers a small example.test whose www address has PTR
// records naming a host no word list holds, a stale name, a name outside
// the domain, an excluded name and www itself. It counts the PTR queries.
type reverseZone struct {
	mu  sync.Mutex
	ptr int
}

func (z *reverseZone) answer(q dnstest.Query) dnstest.Reply {
	if q.Type == dnsmessage.TypePTR {
		z.mu.Lock()
		z.ptr++
		z.mu.Unlock()
	}
	switch q.Name {
	case "example.test":
		return dnstest.Reply{}
	case "www.example.test", "host-12.dc1.example.test":
		return dnstest.Reply{A: []string{"192.0.2.10"}}
	case "db.example.test":
		return dnstest.Reply{A: []string{"10.0.0.5"}} // private: never reverse-looked up
	case "_sip._tcp.example.test":
		return dnstest.Reply{SRV: []string{"10 5 5060 www.example.test"}}
	case "10.2.0.192.in-addr.arpa":
		return dnstest.Reply{PTR: []string{"host-12.dc1.example.test", "stale-1.example.test", "other.example.net", "vpn.corp.example.test", "www.example.test"}}
	}
	return dnstest.NXDomain
}

func (z *reverseZone) ptrQueries() int {
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.ptr
}

// collect runs cfg and returns its results by name, its notices, its final
// stats and how many KindDone events it sent.
func collect(t *testing.T, cfg subenum.Config) (results map[string]subenum.Result, notices []subenum.Event, stats subenum.Stats, dones int) {
	t.Helper()
	events, err := subenum.Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	results = map[string]subenum.Result{}
	for ev := range events {
		switch ev.Kind {
		case subenum.KindResult:
			results[ev.Result.Name] = ev.Result
		case subenum.KindNotice:
			notices = append(notices, ev)
		case subenum.KindDone:
			stats = ev.Stats
			dones++
		}
	}
	return results, notices, stats, dones
}

// TestPTR covers #476 for the library: Config.PTR runs the command line's
// -ptr pass after the scan. A name only a PTR record gives is reported with
// Sources "ptr" once it resolves, a stale PTR name is not, private
// addresses and excluded names are never asked, the final Stats count the
// pass, and there is still exactly one KindDone. Without PTR, no PTR query
// is sent.
func TestPTR(t *testing.T) {
	t.Parallel()
	zone := &reverseZone{}
	srv := dnstest.Start(t, zone.answer)
	cfg := subenum.Config{
		Domain: "example.test", Words: []string{"www", "db"}, Resolver: srv.Addr, Types: []string{"A"},
		Timeout: 10 * time.Second, Attempts: 2, Exclude: []string{"*.corp.example.test"},
	}

	results, _, stats, _ := collect(t, cfg)
	if len(results) != 2 || zone.ptrQueries() != 0 || stats.PTRAddresses != 0 {
		t.Fatalf("without PTR: results %v, %d PTR queries, stats %+v", results, zone.ptrQueries(), stats)
	}

	cfg.PTR = true
	results, _, stats, dones := collect(t, cfg)
	if dones != 1 {
		t.Errorf("%d KindDone events, want 1", dones)
	}
	host, ok := results["host-12.dc1.example.test"]
	if !ok || !slices.Equal(host.Sources, []string{"ptr"}) {
		t.Errorf("host-12.dc1: %+v (found %v), want a result with Sources [ptr]", host, ok)
	}
	if got := results["www.example.test"].Sources; !slices.Equal(got, []string{"wordlist"}) {
		t.Errorf("www: Sources %v, want [wordlist]", got)
	}
	for _, name := range []string{"stale-1.example.test", "other.example.net", "vpn.corp.example.test"} {
		if _, ok := results[name]; ok {
			t.Errorf("%s was reported", name)
		}
	}
	// One public address (10.0.0.5 is private); host-12.dc1 and stale-1 are
	// the new names under the domain.
	if stats.PTRAddresses != 1 || stats.PTRCandidates != 2 || zone.ptrQueries() != 1 {
		t.Errorf("PTRAddresses %d, PTRCandidates %d, %d PTR queries; want 1, 2, 1", stats.PTRAddresses, stats.PTRCandidates, zone.ptrQueries())
	}
	if stats.Found != 3 || stats.Total() != 4 {
		t.Errorf("Found %d, Total %d; want 3 found of 4 names (two words, two PTR names)", stats.Found, stats.Total())
	}
}

// TestPTRSharesMaxQueries checks that the PTR pass tests names within what
// the scan left of MaxQueries, and says so when nothing is left.
func TestPTRSharesMaxQueries(t *testing.T) {
	t.Parallel()
	zone := &reverseZone{}
	srv := dnstest.Start(t, zone.answer)
	cfg := subenum.Config{
		Domain: "example.test", Words: []string{"www", "db"}, Resolver: srv.Addr, Types: []string{"A"},
		Timeout: 10 * time.Second, Attempts: 2, PTR: true, MaxQueries: 3,
	}
	_, _, stats, _ := collect(t, cfg)
	if stats.Total() != 3 || stats.Skipped == 0 {
		t.Errorf("MaxQueries 3: Total %d, Skipped %d; want 3 names tested and the rest skipped", stats.Total(), stats.Skipped)
	}

	cfg.MaxQueries = 2
	results, notices, stats, _ := collect(t, cfg)
	if _, ok := results["host-12.dc1.example.test"]; ok || stats.Total() != 2 || stats.PTRCandidates != 0 {
		t.Errorf("MaxQueries 2: results %v, Total %d, PTRCandidates %d; want no PTR name tested", results, stats.Total(), stats.PTRCandidates)
	}
	if !slices.ContainsFunc(notices, func(ev subenum.Event) bool {
		return ev.Notice == subenum.NoticePTR && strings.Contains(ev.Message, "MaxQueries")
	}) {
		t.Errorf("notices %+v lack a NoticePTR about MaxQueries", notices)
	}
	// #506: the untested PTR names count as skipped, as on the command
	// line, so the verdict says the budget left names untested.
	if v, reason := stats.Verdict(false); stats.Skipped == 0 || v != "degraded" || !strings.Contains(reason, "MaxQueries") {
		t.Errorf("Skipped %d, verdict %s (%s); want the PTR names skipped and degraded naming MaxQueries", stats.Skipped, v, reason)
	}
}

// trioZone answers trio.example.test with three public addresses whose PTR
// records each name a host, after ptrDelay.
func trioZone(ptrDelay time.Duration) func(dnstest.Query) dnstest.Reply {
	return func(q dnstest.Query) dnstest.Reply {
		if q.Type == dnsmessage.TypePTR {
			if rest, ok := strings.CutSuffix(q.Name, ".2.0.192.in-addr.arpa"); ok {
				return dnstest.Reply{PTR: []string{"host-" + rest + ".example.test"}, Delay: ptrDelay}
			}
			return dnstest.NXDomain
		}
		switch q.Name {
		case "example.test":
			return dnstest.Reply{}
		case "trio.example.test":
			return dnstest.Reply{A: []string{"192.0.2.10", "192.0.2.11", "192.0.2.12"}}
		}
		return dnstest.NXDomain
	}
}

// hasPTRNotice reports whether notices hold a NoticePTR containing every
// one of parts.
func hasPTRNotice(notices []subenum.Event, parts ...string) bool {
	return slices.ContainsFunc(notices, func(ev subenum.Event) bool {
		if ev.Notice != subenum.NoticePTR {
			return false
		}
		for _, p := range parts {
			if !strings.Contains(ev.Message, p) {
				return false
			}
		}
		return true
	})
}

// TestPTRNoticeAddressCap covers #547: when MaxQueries is smaller than the
// number of addresses found, the pass asks that many and says how many it
// left unasked.
func TestPTRNoticeAddressCap(t *testing.T) {
	t.Parallel()
	srv := dnstest.Start(t, trioZone(0))
	cfg := subenum.Config{
		Domain: "example.test", Words: []string{"trio"}, Resolver: srv.Addr, Types: []string{"A"},
		Timeout: 10 * time.Second, Attempts: 2, PTR: true, MaxQueries: 2,
	}
	_, notices, stats, _ := collect(t, cfg)
	if !hasPTRNotice(notices, "MaxQueries of 2 left 1 addresses unasked") {
		t.Errorf("notices %+v lack the address-cap NoticePTR", notices)
	}
	if stats.PTRAddresses != 2 {
		t.Errorf("PTRAddresses %d, want 2 (the cap)", stats.PTRAddresses)
	}
}

// TestPTRNoticeMaxDuration covers #547: a pass whose PTR answers outlast
// MaxDuration says how many addresses it asked before the time ran out.
func TestPTRNoticeMaxDuration(t *testing.T) {
	t.Parallel()
	srv := dnstest.Start(t, trioZone(1500*time.Millisecond))
	cfg := subenum.Config{
		Domain: "example.test", Words: []string{"trio"}, Resolver: srv.Addr, Types: []string{"A"},
		Timeout: 3 * time.Second, Attempts: 1, Concurrency: 1, PTR: true, MaxDuration: time.Second,
	}
	_, notices, stats, _ := collect(t, cfg)
	if !hasPTRNotice(notices, "MaxDuration ran out after", "of 3 addresses") {
		t.Errorf("notices %+v lack the MaxDuration NoticePTR", notices)
	}
	if stats.PTRAddresses >= 3 {
		t.Errorf("PTRAddresses %d, want fewer than 3 asked", stats.PTRAddresses)
	}
	// #506: graded as the command line grades it.
	if v, reason := stats.Verdict(false); !stats.PTRExpired || v != "degraded" || !strings.Contains(reason, "MaxDuration") {
		t.Errorf("PTRExpired %v, verdict %s (%s); want degraded naming MaxDuration", stats.PTRExpired, v, reason)
	}
}

// TestPTRNoticeExcluded covers #506: the library reports the addresses
// Exclude rules out and what the PTR records gave, as the command line and
// the TUI do.
func TestPTRNoticeExcluded(t *testing.T) {
	t.Parallel()
	srv := dnstest.Start(t, trioZone(0))
	cfg := subenum.Config{
		Domain: "example.test", Words: []string{"trio"}, Resolver: srv.Addr, Types: []string{"A"},
		Timeout: 10 * time.Second, Attempts: 2, PTR: true, Exclude: []string{"11.2.0.192.in-addr.arpa"},
	}
	_, notices, stats, _ := collect(t, cfg)
	if !hasPTRNotice(notices, "skipped 1 addresses whose reverse names Exclude rules out") {
		t.Errorf("notices %+v lack the exclusion NoticePTR", notices)
	}
	if !hasPTRNotice(notices, "2 addresses gave 2 names, 2 of them new under example.test") {
		t.Errorf("notices %+v lack the names NoticePTR", notices)
	}
	if stats.PTRAddresses != 2 {
		t.Errorf("PTRAddresses %d, want 2", stats.PTRAddresses)
	}
}

// TestServiceNames covers #476 for the library: Config.ServiceNames looks
// up the command line's -srv names, reported with Sources "srv", and is
// refused without SRV among Types, as PTR is without an address type.
func TestServiceNames(t *testing.T) {
	t.Parallel()
	zone := &reverseZone{}
	srv := dnstest.Start(t, zone.answer)
	cfg := subenum.Config{
		Domain: "example.test", Words: []string{"www"}, Resolver: srv.Addr, Types: []string{"A", "SRV"},
		Timeout: 10 * time.Second, Attempts: 2, ServiceNames: true,
	}
	results, _, _, _ := collect(t, cfg)
	sip, ok := results["_sip._tcp.example.test"]
	if !ok || !slices.Equal(sip.Sources, []string{"srv"}) {
		t.Errorf("_sip._tcp: %+v (found %v), want a result with Sources [srv]", sip, ok)
	}

	cfg.Types = []string{"A"}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "ServiceNames") {
		t.Errorf("ServiceNames without SRV: error %v", err)
	}
	if err := (subenum.Config{Domain: "example.test", Types: []string{"CNAME"}, PTR: true}).Validate(); err == nil || !strings.Contains(err.Error(), "PTR") {
		t.Errorf("PTR without A or AAAA: error %v", err)
	}
	// Simulated scans send no queries, so PTR is ignored there. The invented
	// AAAA values are in a documentation range no address scope covers, so
	// only that rule keeps their PTR queries from being sent (#509).
	silent := dnstest.Start(t, func(dnstest.Query) dnstest.Reply { return dnstest.NXDomain })
	_, stats, err := subenum.Scan(context.Background(), subenum.Config{Domain: "example.test", Words: []string{"www", "api", "mail"},
		Types: []string{"A", "AAAA"}, Simulate: true, Seed: 1, HitRate: 100, PTR: true, Resolver: silent.Addr})
	if err != nil || stats.PTRAddresses != 0 || stats.Found != 3 {
		t.Errorf("simulated PTR: %v, PTRAddresses %d, found %d; want no pass over the 3 names found", err, stats.PTRAddresses, stats.Found)
	}
	if n := silent.Queries(); n != 0 {
		t.Errorf("a simulated scan with PTR sent %d DNS queries", n)
	}
}
