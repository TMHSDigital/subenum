package scan

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/dnstest"
)

// TestTakeoverHintRespectsExclude covers #316: the takeover hint never looks
// up a CNAME target or NS host that -exclude puts out of scope, still
// reports the provider match (which needs no query), and gives no dangling
// verdict for an excluded name. A target in scope is still checked.
func TestTakeoverHintRespectsExclude(t *testing.T) {
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch q.Name {
		case "www.example.com":
			return dnstest.Reply{CNAME: "vpn.example.com"}
		case "app.example.com":
			return dnstest.Reply{CNAME: "acme.herokuapp.com"}
		case "old.example.com":
			return dnstest.Reply{CNAME: "gone.example.net"}
		case "dev.example.com":
			if q.Type == dnsmessage.TypeNS {
				return dnstest.Reply{NS: []string{"ns.out.example"}}
			}
			return dnstest.Reply{}
		case "example.com":
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	})
	cfg := Config{
		Domain: "example.com", Entries: []string{"www", "app", "old", "dev"}, Concurrency: 1,
		Timeout: 2 * time.Second, Attempts: 1, Types: []string{"CNAME", "NS"},
		Exclude:   []string{"vpn.example.com", "*.herokuapp.com", "ns.out.example"},
		DNSServer: srv.Addr, Resolver: dns.NewResolver(2*time.Second, srv.Addr),
	}
	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)
	hints := map[string]string{}
	var errs []Event
	for ev := range events {
		switch ev.Kind {
		case EventResult:
			hints[ev.Result.Subdomain] = ev.Result.Takeover
		case EventError:
			errs = append(errs, ev)
		}
	}
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	want := map[string]string{
		"www.example.com": "",                // excluded target: not looked up, so never dangling
		"app.example.com": "provider:heroku", // the provider match needs no query
		"old.example.com": "dangling",        // in scope: still checked
		"dev.example.com": "",                // excluded name server: not looked up
	}
	for name, hint := range want {
		got, ok := hints[name]
		if !ok {
			t.Errorf("%s not reported (results %v)", name, hints)
		} else if got != hint {
			t.Errorf("%s takeover hint = %q, want %q", name, got, hint)
		}
	}
	for _, name := range []string{"vpn.example.com", "acme.herokuapp.com", "ns.out.example"} {
		for _, qt := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			if n := srv.QueriesFor(name, qt); n != 0 {
				t.Errorf("%d %v queries for excluded %s, want 0", n, qt, name)
			}
		}
	}
	if srv.QueriesFor("gone.example.net", dnsmessage.TypeA) == 0 {
		t.Error("the in-scope CNAME target was never looked up")
	}
}

// TestTakeoverLookupsStopAtMaxQueries: the takeover hint's target lookups
// are bounded by MaxQueries, counted apart from the names tested, and a
// notice says once when they stop.
func TestTakeoverLookupsStopAtMaxQueries(t *testing.T) {
	entries := []string{"a", "b", "c", "d", "e"}
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		if label, ok := strings.CutSuffix(q.Name, ".example.com"); ok && len(label) == 1 {
			if q.Type == dnsmessage.TypeNS {
				return dnstest.Reply{NS: []string{label + "1.example.net", label + "2.example.net", label + "3.example.net"}}
			}
			return dnstest.Reply{}
		}
		if strings.HasSuffix(q.Name, ".example.net") {
			return dnstest.Reply{A: []string{"192.0.2.1"}}
		}
		if q.Name == "example.com" {
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	})
	cfg := Config{
		Domain: "example.com", Entries: entries, Concurrency: 1, MaxQueries: 5,
		Timeout: 2 * time.Second, Attempts: 1, Types: []string{"NS"},
		DNSServer: srv.Addr, Resolver: dns.NewResolver(2*time.Second, srv.Addr),
	}
	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)
	found := 0
	var notices []string
	for ev := range events {
		switch {
		case ev.Kind == EventResult:
			found++
		case ev.Kind == EventNotice && strings.Contains(ev.Message, "takeover checks stopped"):
			notices = append(notices, ev.Message)
		}
	}
	if found != len(entries) {
		t.Errorf("%d results, want %d: the target lookups do not use up the names' budget", found, len(entries))
	}
	looked := 0
	for _, e := range entries {
		for i := 1; i <= 3; i++ {
			if srv.QueriesFor(fmt.Sprintf("%s%d.example.net", e, i), dnsmessage.TypeA) > 0 {
				looked++
			}
		}
	}
	if looked != 5 {
		t.Errorf("%d name servers looked up, want 5 (MaxQueries)", looked)
	}
	if len(notices) != 1 || !strings.Contains(notices[0], "{max_queries} 5") {
		t.Errorf("notices %q, want one saying the takeover checks stopped at the budget", notices)
	}
}

// TestFollowUpLookupsAfterTheDeadline covers #512: a name whose lookup was
// sent before the -max-duration deadline and answered after it still gets
// the lookup that settles its takeover hint, instead of that lookup being
// refused a rate slot and the dangling CNAME losing its hint.
func TestFollowUpLookupsAfterTheDeadline(t *testing.T) {
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch q.Name {
		case "old.example.com":
			return dnstest.Reply{CNAME: "gone.example.net", Delay: 600 * time.Millisecond}
		case "example.com":
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	})
	cfg := Config{
		Domain: "example.com", Entries: []string{"old"}, Concurrency: 1,
		Timeout: 3 * time.Second, Attempts: 1, Types: []string{"CNAME"},
		// A rate puts the limiter, and with it the send deadline, on the
		// lookups; the deadline passes while old's answer is on its way.
		Rate: 100, Deadline: time.Now().Add(300 * time.Millisecond),
		DNSServer: srv.Addr, Resolver: dns.NewResolver(3*time.Second, srv.Addr),
	}
	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)
	hint, found := "", false
	for ev := range events {
		if ev.Kind == EventResult && ev.Result.Subdomain == "old.example.com" {
			hint, found = ev.Result.Takeover, true
		}
	}
	if !found || hint != "dangling" {
		t.Errorf("old.example.com: found %v, takeover hint %q; want it found with the hint dangling", found, hint)
	}
}

// TestRetryFollowUpLookupsAfterTheDeadline is #512's case in the
// RetryInconclusive pass (#577): a name whose retry was sent before the
// -max-duration deadline and answered after it still gets the lookup that
// settles its takeover hint.
func TestRetryFollowUpLookupsAfterTheDeadline(t *testing.T) {
	var asked atomic.Int64
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch q.Name {
		case "old.example.com":
			if asked.Add(1) == 1 {
				return dnstest.Dropped // the main pass times out
			}
			return dnstest.Reply{CNAME: "gone.example.net", Delay: 800 * time.Millisecond}
		case "example.com":
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	})
	cfg := Config{
		Domain: "example.com", Entries: []string{"old"}, Concurrency: 1,
		Timeout: time.Second, Attempts: 1, Types: []string{"CNAME"}, RetryInconclusive: true,
		// The retry is sent about a second in, before the deadline, and its
		// answer comes after it.
		Rate: 100, Deadline: time.Now().Add(1400 * time.Millisecond),
		DNSServer: srv.Addr, Resolver: dns.NewResolver(time.Second, srv.Addr),
	}
	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)
	hint, found := "", false
	var done *Event
	for ev := range events {
		switch {
		case ev.Kind == EventResult && ev.Result.Subdomain == "old.example.com":
			hint, found = ev.Result.Takeover, true
		case ev.Kind == EventDone:
			done = &ev
		}
	}
	if done == nil || done.Stats.Recovered != 1 {
		t.Fatalf("done %+v, want old.example.com recovered by the retry pass", done)
	}
	if !found || hint != "dangling" {
		t.Errorf("old.example.com: found %v, takeover hint %q; want it found with the hint dangling", found, hint)
	}
}
