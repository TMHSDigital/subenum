package scan

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/dnstest"
)

// TestFollowTargets covers #432: CNAME, MX, NS and HTTPS (#438) values
// under the target are followed, once each; the target itself, names
// outside it, excluded names, other record types and an HTTPS "." target
// are not.
func TestFollowTargets(t *testing.T) {
	cfg := Config{Domain: "example.com", scope: newScope([]string{"*.corp.example.com"})}
	got := followTargets(cfg, []dns.Record{
		{Type: "CNAME", Value: "LB-7.Int.example.com."},
		{Type: "MX", Value: "10 mx1.example.com"},
		{Type: "NS", Value: "ns1.example.com"},
		{Type: "NS", Value: "ns1.example.com"},
		{Type: "CNAME", Value: "cdn.example.net"},
		{Type: "CNAME", Value: "example.com"},
		{Type: "CNAME", Value: "vpn.corp.example.com"},
		{Type: "TXT", Value: "x.example.com"},
		{Type: "A", Value: "192.0.2.1"},
		{Type: "HTTPS", Value: "0 edge.example.com"},        // AliasMode (#438)
		{Type: "HTTPS", Value: "1 alt.example.com alpn=h2"}, // ServiceMode
		{Type: "HTTPS", Value: "1 . alpn=h2,h3 port=443"},   // the name itself
		{Type: "HTTPS", Value: "0 edge.cdn.example.net"},    // outside the target
	})
	want := []string{"lb-7.int.example.com", "mx1.example.com", "ns1.example.com", "edge.example.com", "alt.example.com"}
	if !slices.Equal(got, want) {
		t.Errorf("targets %v, want %v", got, want)
	}
}

// TestDispatcherFollow covers #432: a target is queued once, before the
// remaining candidates, and not when the scan tests it anyway as an entry
// or as a child of a queued parent; past a budget it is counted as skipped.
func TestDispatcherFollow(t *testing.T) {
	d := testDispatcher(Config{Entries: []string{"www", "api"}, RecursiveEntries: []string{"x"}, Recursive: true, FollowRecords: true}, 2)
	if j, _ := d.next(); j.domain != "www.example.com" {
		t.Fatalf("first job %s", j.domain)
	}
	d.expand(job{domain: "www.example.com", depth: 1})
	d.follow([]string{"lb.example.com", "api.example.com", "x.www.example.com", "lb.example.com"})
	if d.remaining != 1+1+1 { // api, x.www, lb
		t.Errorf("remaining %d, want 3", d.remaining)
	}
	j, _ := d.next()
	if j.domain != "lb.example.com" || !j.followed || j.root != -1 {
		t.Errorf("next job %+v, want the followed lb.example.com", j)
	}
	if got := drain(d); !slices.Equal(got, []string{"api.example.com", "x.www.example.com"}) {
		t.Errorf("rest %v", got)
	}
	d.follow([]string{"lb.example.com"}) // already tested
	if d.remaining != 0 {
		t.Errorf("a target tested once was queued again")
	}

	// A recursion candidate already followed is not generated again.
	d = testDispatcher(Config{Entries: []string{"www"}, Recursive: true, FollowRecords: true}, 2)
	d.follow([]string{"www.www.example.com"})
	d.expand(job{domain: "www.example.com", depth: 1})
	if got := drain(d); !slices.Equal(got, []string{"www.www.example.com", "www.example.com"}) {
		t.Errorf("followed then expanded: %v", got)
	}

	// Past the budget the queue and later targets are skipped.
	d = testDispatcher(Config{Entries: []string{"www"}, FollowRecords: true, MaxQueries: 1}, 1)
	d.follow([]string{"a.example.com", "b.example.com"})
	drain(d)
	d.follow([]string{"c.example.com"})
	if d.admitted != 1 || d.skipped != 3 || d.remaining != 0 {
		t.Errorf("admitted %d skipped %d remaining %d, want 1, 3 and 0", d.admitted, d.skipped, d.remaining)
	}
}

// TestDispatcherFollowBound checks that one scan queues at most
// MaxFollowed record targets, however many the found names point at, and
// says how many more it did not look up.
func TestDispatcherFollowBound(t *testing.T) {
	d := testDispatcher(Config{Entries: []string{"www"}, FollowRecords: true}, 1)
	names := make([]string, MaxFollowed+5)
	for i := range names {
		names[i] = fmt.Sprintf("n%d.example.com", i)
	}
	d.follow(names[:MaxFollowed-1])
	d.follow(names[MaxFollowed-1:])
	if d.followQueued != MaxFollowed || d.followDropped != 5 || d.remaining != 1+MaxFollowed {
		t.Fatalf("queued %d, dropped %d, remaining %d; want %d, 5 and %d", d.followQueued, d.followDropped, d.remaining, MaxFollowed, 1+MaxFollowed)
	}
	events := make(chan Event, 4)
	var stats counters
	d.finish(context.Background(), &stats, events)
	close(events)
	if got := stats.snapshot().FollowDropped; got != 5 {
		t.Errorf("Stats.FollowDropped = %d, want 5 (#568)", got)
	}
	var notice *Event
	for ev := range events {
		if ev.Kind == EventNotice && ev.Notice == NoticeSkip {
			notice = &ev
		}
	}
	if notice == nil || !strings.Contains(notice.Message, "5 more were not looked up") {
		t.Errorf("notice %+v, want the dropped targets counted", notice)
	}
}

// TestRunFollowRecords covers #432 end to end: a name only a CNAME names is
// found with FollowRecords, and so is its own CNAME target; without
// FollowRecords neither is.
func TestRunFollowRecords(t *testing.T) {
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch q.Name {
		case "example.com":
			return dnstest.Reply{}
		case "app.example.com":
			return dnstest.Reply{CNAME: "lb-7.int.example.com", A: []string{"192.0.2.7"}}
		case "lb-7.int.example.com":
			return dnstest.Reply{CNAME: "edge.example.com", A: []string{"192.0.2.7"}}
		case "edge.example.com":
			return dnstest.Reply{A: []string{"192.0.2.7"}}
		}
		return dnstest.NXDomain
	})
	addr := srv.Addr
	run := func(follow bool) map[string]bool {
		cfg := Config{
			Domain: "example.com", Entries: []string{"app", "www"},
			Concurrency: 2, Timeout: time.Second, Attempts: 1, Types: []string{"A", "CNAME"},
			FollowRecords: follow, Exclude: []string{"vpn.example.com"},
			Resolver: dns.NewResolver(time.Second, addr), DNSServer: addr,
		}
		found := map[string]bool{}
		events := make(chan Event, 64)
		go Run(context.Background(), cfg, events)
		for ev := range events {
			if ev.Kind == EventResult {
				found[ev.Result.Subdomain] = true
				if ev.Followed != (ev.Result.Subdomain != "app.example.com") {
					t.Errorf("%s: Followed %v", ev.Result.Subdomain, ev.Followed)
				}
			}
		}
		return found
	}
	if got, want := run(true), map[string]bool{"app.example.com": true, "lb-7.int.example.com": true, "edge.example.com": true}; !maps.Equal(got, want) {
		t.Errorf("FollowRecords found %v, want %v", got, want)
	}
	if got := run(false); !maps.Equal(got, map[string]bool{"app.example.com": true}) {
		t.Errorf("without FollowRecords found %v", got)
	}
}

// TestFollowedNamesLeaveRootDoneBehind covers #503: followed targets are
// tested out of the same MaxQueries as the entries, so when the budget
// stops the scan, RootDone, where a scan of the rest starts, is short of
// MaxQueries by the followed names tested.
func TestFollowedNamesLeaveRootDoneBehind(t *testing.T) {
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch q.Name {
		case "example.com":
			return dnstest.Reply{}
		case "app.example.com":
			return dnstest.Reply{CNAME: "lb-7.int.example.com", A: []string{"192.0.2.7"}}
		case "lb-7.int.example.com":
			return dnstest.Reply{A: []string{"192.0.2.7"}}
		}
		return dnstest.NXDomain
	})
	// More entries and a larger budget than the chunks the worker takes
	// ahead, so app's target is queued while entries are still admitted.
	const budget = 200
	entries := []string{"app"}
	for i := range 399 {
		entries = append(entries, fmt.Sprintf("n%d", i))
	}
	cfg := Config{
		Domain: "example.com", Entries: entries,
		Concurrency: 1, Timeout: time.Second, Attempts: 1, Types: []string{"A", "CNAME"},
		FollowRecords: true, MaxQueries: budget,
		Resolver: dns.NewResolver(time.Second, srv.Addr), DNSServer: srv.Addr,
	}
	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)
	var followed int64
	var final Stats
	for ev := range events {
		switch ev.Kind {
		case EventResult:
			if ev.Followed {
				followed++
			}
		case EventDone:
			final = ev.Stats
		}
	}
	if followed != 1 {
		t.Fatalf("%d followed names tested, want lb-7.int.example.com (stats %+v)", followed, final)
	}
	if final.RootDone != budget-followed {
		t.Errorf("RootDone %d, want %d: %d queries less the followed name", final.RootDone, budget-followed, budget)
	}
}

// TestDispatcherFollowedDepth covers #481: a followed target that is a
// recursion candidate under a parent not found yet is tested at its natural
// depth, so a find expands it; any other followed target stays at the depth
// limit and is never expanded.
func TestDispatcherFollowedDepth(t *testing.T) {
	d := testDispatcher(Config{Entries: []string{"www", "dev", "app"}, Recursive: true, FollowRecords: true}, 3)
	if j, _ := d.next(); j.domain != "www.example.com" {
		t.Fatalf("first job %s", j.domain)
	}
	d.follow([]string{"app.dev.example.com", "lb.example.com", "zz.dev.example.com", "a.b.c.example.com"})
	want := map[string]int{
		"app.dev.example.com": 2, // app is an entry: a candidate under dev
		"lb.example.com":      3, // depth 1, not under a parent
		"zz.dev.example.com":  3, // zz is no entry: never a candidate
		"a.b.c.example.com":   3, // deeper than the limit allows expanding
	}
	for range want {
		j, _ := d.next()
		if !j.followed || j.depth != want[j.domain] {
			t.Errorf("followed job %+v, want depth %d", j, want[j.domain])
		}
	}
}

// TestRecursiveFollowExpandsEarlyTarget covers #481's repro: www's CNAME
// points at app.dev before dev is found; app.dev's subtree is still
// enumerated, whichever order the wordlist gives.
func TestRecursiveFollowExpandsEarlyTarget(t *testing.T) {
	zone := map[string][]dns.Record{
		"www.example.com":        {{Type: "CNAME", Value: "app.dev.example.com"}},
		"dev.example.com":        {{Type: "A", Value: "192.0.2.30"}},
		"app.dev.example.com":    {{Type: "A", Value: "192.0.2.20"}},
		"v1.app.dev.example.com": {{Type: "A", Value: "192.0.2.21"}},
	}
	for _, entries := range [][]string{{"www", "dev", "app", "v1"}, {"dev", "www", "app", "v1"}} {
		cfg := Config{
			Domain: "example.com", Entries: entries, Concurrency: 1, Timeout: time.Second, Attempts: 1,
			Simulate: true, Types: []string{"A", "CNAME"}, Recursive: true, Depth: 3, FollowRecords: true,
			resolveHook: func(_ context.Context, name string) ([]dns.Record, dns.Outcome) {
				if r, ok := zone[name]; ok {
					return r, dns.OutcomeFound
				}
				return nil, dns.OutcomeNXDomain
			},
		}
		events := make(chan Event, 256)
		go Run(context.Background(), cfg, events)
		found := map[string]bool{}
		for ev := range events {
			if ev.Kind == EventResult {
				found[ev.Result.Subdomain] = true
			}
		}
		if !found["v1.app.dev.example.com"] || len(found) != len(zone) {
			t.Errorf("wordlist %v: found %v, want all of %v", entries, slices.Sorted(maps.Keys(found)), slices.Sorted(maps.Keys(zone)))
		}
	}
}

// TestFollowedNamesAreNotSkippedTwice covers #536: a FollowRecords target
// tested before its parent was found is not counted as skipped when a
// budget stops the scan with that parent's children still to be generated.
func TestFollowedNamesAreNotSkippedTwice(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no exclusions":               {},
		"with exclusions":             {Exclude: []string{"zzz.example.com"}},
		"multi-label":                 {RecursiveEntries: []string{"x", "y", "a.b"}},
		"multi-label with exclusions": {RecursiveEntries: []string{"x", "y", "a.b"}, Exclude: []string{"zzz.example.com"}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg.Entries, cfg.Recursive, cfg.FollowRecords, cfg.MaxQueries = []string{"www", "api"}, true, true, 3
			children := 3
			if cfg.RecursiveEntries == nil {
				cfg.RecursiveEntries, children = []string{"x", "y"}, 2
			}
			d := testDispatcher(cfg, 2)
			if j, _ := d.next(); j.domain != "www.example.com" {
				t.Fatalf("first job %s", j.domain)
			}
			// www names x.api, which is tested now; api is found after it.
			d.follow([]string{"x.api.example.com"})
			if j, _ := d.next(); j.domain != "x.api.example.com" || !j.followed {
				t.Fatalf("second job %+v, want the followed x.api.example.com", j)
			}
			if j, _ := d.next(); j.domain != "api.example.com" {
				t.Fatalf("third job %s", j.domain)
			}
			d.expand(job{domain: "api.example.com", depth: 1})
			if _, ok := d.next(); ok {
				t.Fatal("a fourth job was admitted past the budget of 3")
			}
			// Of api's children, x.api was tested; the others were not.
			if want := children - 1; d.skipped != want || d.admitted != 3 {
				t.Errorf("skipped %d, admitted %d; want %d skipped and 3 admitted", d.skipped, d.admitted, want)
			}
		})
	}
}
