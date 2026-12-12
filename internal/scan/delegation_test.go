package scan

import (
	"context"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/dnstest"
)

// delegationZone serves example.com with subzones whose every name server
// is gone (old, old2), one delegated to a name server that exists (lame),
// and www. Asked to recurse, as a resolver would, a gone subzone is
// SERVFAIL; asked without recursion, as the zone's own server, it is a
// referral. tcpOnly makes the referrals arrive truncated over UDP.
func delegationZone(t *testing.T, tcpOnly bool) *dnstest.Server {
	t.Helper()
	return dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch q.Name {
		case "example.com":
			return dnstest.Reply{}
		case "www.example.com":
			return dnstest.Reply{A: []string{"192.0.2.10"}}
		case "ns.example.com":
			return dnstest.Reply{A: []string{"192.0.2.53"}}
		case "old.example.com", "old2.example.com", "lame.example.com":
			if q.Recursive {
				return dnstest.ServFail
			}
			host := "ns1.gone.example.net"
			if q.Name == "lame.example.com" {
				host = "ns.example.com"
			}
			return dnstest.Reply{Referral: []string{host}, Truncate: tcpOnly && !q.TCP}
		}
		return dnstest.NXDomain
	})
}

// runDelegationScan scans entries of example.com on srv and returns the
// takeover hint of each result, the notices and the final stats.
func runDelegationScan(t *testing.T, srv *dnstest.Server, cfg Config) (map[string]string, map[string][]dns.Record, []string, Stats) {
	t.Helper()
	cfg.Domain, cfg.Concurrency, cfg.Attempts = "example.com", 1, 1
	cfg.Timeout = 2 * time.Second
	cfg.DNSServer, cfg.Resolver = srv.Addr, dns.NewResolver(2*time.Second, srv.Addr)
	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)
	hints, records := map[string]string{}, map[string][]dns.Record{}
	var notices []string
	var stats Stats
	for ev := range events {
		switch ev.Kind {
		case EventResult:
			hints[ev.Result.Subdomain] = ev.Result.Takeover
			records[ev.Result.Subdomain] = ev.Result.Records
		case EventNotice:
			notices = append(notices, ev.Message)
		case EventError:
			t.Fatalf("error: %s", ev.Message)
		case EventDone:
			stats = ev.Stats
		}
	}
	return hints, records, notices, stats
}

// TestDanglingDelegationAtParent covers #406: under NS, a name that ends
// SERVFAIL is asked of the zone's name servers without recursion; one
// delegated only to name servers that do not exist is reported with its
// referral's NS records and flagged dangling-ns, while one whose name
// server exists stays inconclusive. The checks are counted in the stats and
// in QueriesSent.
func TestDanglingDelegationAtParent(t *testing.T) {
	srv := delegationZone(t, false)
	hints, records, _, st := runDelegationScan(t, srv, Config{
		Entries: []string{"www", "old", "lame", "missing"}, Types: []string{"A", "NS"}, ZoneServer: srv.Addr,
	})
	if hints["old.example.com"] != dns.DanglingNS {
		t.Errorf("old.example.com hint = %q (results %v), want %s", hints["old.example.com"], hints, dns.DanglingNS)
	}
	if want := []dns.Record{{Type: "NS", Value: "ns1.gone.example.net"}}; len(records["old.example.com"]) != 1 || records["old.example.com"][0] != want[0] {
		t.Errorf("old.example.com records = %v, want %v", records["old.example.com"], want)
	}
	if _, ok := hints["lame.example.com"]; ok {
		t.Error("lame.example.com, delegated to a name server that exists, was reported")
	}
	if st.Found != 2 || st.Other != 1 || st.Takeover != 1 {
		t.Errorf("found %d, other %d, takeover %d; want 2, 1, 1", st.Found, st.Other, st.Takeover)
	}
	if st.ParentChecks != 2 || st.ParentQueries != 2 {
		t.Errorf("parent checks %d, queries %d; want 2 and 2 (old and lame)", st.ParentChecks, st.ParentQueries)
	}
	if st.QueriesSent < srv.Queries() {
		t.Errorf("QueriesSent %d, but the server saw %d", st.QueriesSent, srv.Queries())
	}
}

// TestDelegationCheckNeedsNS covers #406: without NS among the types, a
// SERVFAIL name is not checked at the zone's name servers.
func TestDelegationCheckNeedsNS(t *testing.T) {
	srv := delegationZone(t, false)
	hints, _, _, st := runDelegationScan(t, srv, Config{Entries: []string{"old"}, Types: []string{"A"}, ZoneServer: srv.Addr})
	if len(hints) != 0 || st.Other != 1 || st.ParentChecks != 0 || st.ParentQueries != 0 {
		t.Errorf("results %v, other %d, parent checks %d, queries %d; want none, 1, 0, 0", hints, st.Other, st.ParentChecks, st.ParentQueries)
	}
}

// TestDelegationCheckMaxQueries covers #406: the checks stop at
// -max-queries. Each check here takes two queries (the UDP referral is
// truncated), so with a budget of two only the first name is checked.
func TestDelegationCheckMaxQueries(t *testing.T) {
	srv := delegationZone(t, true)
	hints, _, _, st := runDelegationScan(t, srv, Config{
		Entries: []string{"old", "old2"}, Types: []string{"NS"}, ZoneServer: srv.Addr, MaxQueries: 2,
	})
	if hints["old.example.com"] != dns.DanglingNS {
		t.Errorf("results %v, want old.example.com flagged", hints)
	}
	if _, ok := hints["old2.example.com"]; ok || st.Other != 1 {
		t.Errorf("old2.example.com was checked past the budget (results %v, other %d)", hints, st.Other)
	}
	if st.ParentChecks != 1 || st.ParentQueries != 2 {
		t.Errorf("parent checks %d, queries %d; want 1 and 2", st.ParentChecks, st.ParentQueries)
	}
}

// TestDelegationCheckWithoutNameServers covers #406: when the zone's name
// servers cannot be found, the scan says so once and goes on, with the NS
// lookup counted.
func TestDelegationCheckWithoutNameServers(t *testing.T) {
	srv := delegationZone(t, false)
	hints, _, notices, st := runDelegationScan(t, srv, Config{Entries: []string{"old", "old2"}, Types: []string{"NS"}})
	if len(hints) != 0 || st.Other != 2 {
		t.Errorf("results %v, other %d; want none and 2", hints, st.Other)
	}
	n := 0
	for _, msg := range notices {
		if strings.Contains(msg, "no name servers found for example.com") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("notices %q, want one saying no name servers were found", notices)
	}
	if st.ParentQueries != 1 || st.ParentChecks != 0 {
		t.Errorf("parent checks %d, queries %d; want 0 and 1 (the NS lookup)", st.ParentChecks, st.ParentQueries)
	}
}

// zoneLookupConfig is a delegation-check config that finds the zone's name
// servers the way a real scan does: through resolver, with no ZoneServer,
// and with their addresses reached on the zone server's port (#468).
func zoneLookupConfig(resolver, zone *dnstest.Server) Config {
	_, port, _ := net.SplitHostPort(zone.Addr)
	return Config{
		Domain: "example.com", Types: []string{"A", "NS"}, Timeout: time.Second,
		DNSServer: resolver.Addr, Resolver: dns.NewResolver(time.Second, resolver.Addr),
		zonePort: port, scope: newScope(nil),
	}
}

// TestDelegationFindsZoneNameServers covers #468: without the lab shortcut,
// the check looks up the zone's name servers through the resolver, keeps
// every address of each, asks them in turn, moves past one that fails, and
// counts the lookups and queries it sent.
func TestDelegationFindsZoneNameServers(t *testing.T) {
	zone := delegationZone(t, false)
	resolver := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch {
		case q.Name == "example.com" && q.Type == dnsmessage.TypeNS:
			return dnstest.Reply{NS: []string{"ns1.example.com", "ns2.example.com"}}
		case q.Name == "ns1.example.com" && q.Type == dnsmessage.TypeA:
			return dnstest.Reply{A: []string{"127.0.0.1"}}
		case q.Name == "ns2.example.com" && q.Type == dnsmessage.TypeA:
			return dnstest.Reply{A: []string{"127.0.0.2"}} // nothing answers there
		case q.Name == "example.com" || strings.HasPrefix(q.Name, "ns"):
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	})
	p := &parentZone{cfg: zoneLookupConfig(resolver, zone)}
	_, port, _ := net.SplitHostPort(zone.Addr)
	endpoints, errMsg, _ := p.servers(context.Background())
	good, bad := net.JoinHostPort("127.0.0.1", port), net.JoinHostPort("127.0.0.2", port)
	if errMsg != "" || len(endpoints) != 2 || !slices.Contains(endpoints, good) || !slices.Contains(endpoints, bad) {
		t.Fatalf("endpoints %v (err %q), want %s and %s", endpoints, errMsg, good, bad)
	}
	lookups := p.queries.Load()
	if lookups != 5 { // NS, then A and AAAA for each host
		t.Errorf("name server lookups counted %d queries, want 5", lookups)
	}

	// The one that fails is asked first, then the next one answers.
	p.endpoints = []string{bad, good}
	var notices []string
	records := p.delegation(context.Background(), "old.example.com", func(m string) { notices = append(notices, m) })
	if want := (dns.Record{Type: "NS", Value: "ns1.gone.example.net"}); len(records) != 1 || records[0] != want {
		t.Errorf("records %v, want %v from the second name server", records, want)
	}
	if len(notices) != 0 || p.checks.Load() != 1 {
		t.Errorf("notices %q, checks %d; want none and 1", notices, p.checks.Load())
	}
	if n := zone.QueriesFor("old.example.com", dnsmessage.TypeNS); n != 1 {
		t.Errorf("the answering name server saw %d delegation queries, want 1", n)
	}
	if p.queries.Load() <= lookups {
		t.Errorf("queries %d after the check, want the delegation queries counted on top of %d", p.queries.Load(), lookups)
	}
}

// TestDelegationUnresolvedNameServers covers #468: when none of the zone's
// name servers resolves, no check is made and the reason is noticed once.
func TestDelegationUnresolvedNameServers(t *testing.T) {
	zone := delegationZone(t, false)
	resolver := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		if q.Name == "example.com" && q.Type == dnsmessage.TypeNS {
			return dnstest.Reply{NS: []string{"ns1.gone.example.net"}}
		}
		if q.Name == "example.com" {
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	})
	p := &parentZone{cfg: zoneLookupConfig(resolver, zone)}
	var notices []string
	for _, name := range []string{"old.example.com", "old2.example.com"} {
		if r := p.delegation(context.Background(), name, func(m string) { notices = append(notices, m) }); r != nil {
			t.Errorf("%s: records %v, want none", name, r)
		}
	}
	if len(notices) != 1 || !strings.Contains(notices[0], "none of the name servers of example.com could be resolved") {
		t.Errorf("notices %q, want one naming the unresolved name servers", notices)
	}
	if p.checks.Load() != 0 || zone.Queries() != 0 {
		t.Errorf("checks %d, zone queries %d; want 0 and 0", p.checks.Load(), zone.Queries())
	}
}

// TestDelegationSkipsDeadEndpoints covers #483: a name server address that
// fails two checks in a row is not asked again, and when every one has, the
// checks stop with one notice instead of a timeout per SERVFAIL name.
func TestDelegationSkipsDeadEndpoints(t *testing.T) {
	zone := delegationZone(t, false)
	resolver := dnstest.Start(t, func(dnstest.Query) dnstest.Reply { return dnstest.NXDomain })
	cfg := zoneLookupConfig(resolver, zone)
	cfg.Timeout = 300 * time.Millisecond
	p := &parentZone{cfg: cfg}
	_, port, _ := net.SplitHostPort(zone.Addr)
	dead := net.JoinHostPort("127.0.0.2", port) // nothing answers there
	p.resolved = true
	p.endpoints = []string{dead, zone.Addr}
	var notices []string
	notice := func(m string) { notices = append(notices, m) }
	for i := range 4 {
		if r := p.delegation(context.Background(), "old.example.com", notice); len(r) != 1 {
			t.Fatalf("check %d: records %v, want the answering server's", i, r)
		}
	}
	if !p.alive(zone.Addr) || p.alive(dead) {
		t.Errorf("alive: answering %v, dead %v; want true and false", p.alive(zone.Addr), p.alive(dead))
	}

	// Every endpoint dead: no check, and one notice.
	q := &parentZone{cfg: cfg}
	q.resolved = true
	q.endpoints = []string{dead}
	for range 4 {
		_ = q.delegation(context.Background(), "old.example.com", notice)
	}
	if len(notices) != 1 || !strings.Contains(notices[0], "stopped answering delegation checks") {
		t.Errorf("notices %q, want one saying the name servers stopped answering", notices)
	}
	if q.checks.Load() != endpointMaxFails {
		t.Errorf("checks %d, want %d before the dead endpoint is given up", q.checks.Load(), endpointMaxFails)
	}
}

// TestDelegationRetriesNameServerLookup covers #482: a name server lookup
// that times out is tried again on the next check instead of turning the
// checks off for the rest of the scan, and says nothing meanwhile.
func TestDelegationRetriesNameServerLookup(t *testing.T) {
	zone := delegationZone(t, false)
	var dropped atomic.Bool
	resolver := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch {
		case q.Name == "example.com" && q.Type == dnsmessage.TypeNS:
			if dropped.CompareAndSwap(false, true) {
				return dnstest.Dropped
			}
			return dnstest.Reply{NS: []string{"ns1.example.com"}}
		case q.Name == "ns1.example.com" && q.Type == dnsmessage.TypeA:
			return dnstest.Reply{A: []string{"127.0.0.1"}}
		case q.Name == "example.com" || q.Name == "ns1.example.com":
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	})
	cfg := zoneLookupConfig(resolver, zone)
	cfg.Timeout = 300 * time.Millisecond
	p := &parentZone{cfg: cfg}
	var notices []string
	notice := func(m string) { notices = append(notices, m) }
	if r := p.delegation(context.Background(), "old.example.com", notice); r != nil || len(notices) != 0 || p.checks.Load() != 0 {
		t.Fatalf("first check, lookup dropped: records %v, notices %q, checks %d; want none of them", r, notices, p.checks.Load())
	}
	r := p.delegation(context.Background(), "old.example.com", notice)
	if want := (dns.Record{Type: "NS", Value: "ns1.gone.example.net"}); len(r) != 1 || r[0] != want || len(notices) != 0 {
		t.Errorf("second check: records %v, notices %q; want the delegation and no notice", r, notices)
	}
}

// TestDelegationBudgetNotice covers #605: once the checks have spent
// MaxQueries they stop with one notice, so a later SERVFAIL name's missing
// dangling-NS hint does not read as a check that found nothing.
func TestDelegationBudgetNotice(t *testing.T) {
	zone := delegationZone(t, false)
	resolver := dnstest.Start(t, func(dnstest.Query) dnstest.Reply { return dnstest.NXDomain })
	cfg := zoneLookupConfig(resolver, zone)
	cfg.MaxQueries = 1
	p := &parentZone{cfg: cfg}
	p.resolved = true
	p.endpoints = []string{zone.Addr}
	var notices []string
	notice := func(m string) { notices = append(notices, m) }
	if r := p.delegation(context.Background(), "old.example.com", notice); len(r) != 1 {
		t.Fatalf("first check: records %v, want the delegation", r)
	}
	for _, name := range []string{"old2.example.com", "lame.example.com"} {
		if r := p.delegation(context.Background(), name, notice); r != nil {
			t.Errorf("%s: records %v, want none past the budget", name, r)
		}
	}
	if len(notices) != 1 || !strings.Contains(notices[0], "delegation checks stopped: {max_queries} 1 reached") {
		t.Errorf("notices %q, want one saying the checks stopped at the budget", notices)
	}
}
