package axfr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/dnstest"
)

// TestTryAsksNameServersAtOnce covers #365: a transfer that stalls no longer
// holds up the next name server's, so eight stalling servers cost about one
// stall, not eight. Each server's transfer still reports in server order.
func TestTryAsksNameServersAtOnce(t *testing.T) {
	const servers = 8
	var hosts []string
	for i := range servers {
		hosts = append(hosts, fmt.Sprintf("ns%d.example.test", i))
	}
	var (
		mu             sync.Mutex
		inFlight, peak int
		release        = make(chan struct{})
		releaseOnce    sync.Once
		stall          = 2 * time.Second
	)
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch {
		case q.Type == dnsmessage.TypeAXFR:
			mu.Lock()
			inFlight++
			peak = max(peak, inFlight)
			if peak == servers {
				releaseOnce.Do(func() { close(release) })
			}
			mu.Unlock()
			// Stall until every server is being asked, or long enough to
			// show they were asked in turn.
			select {
			case <-release:
			case <-time.After(stall):
			}
			mu.Lock()
			inFlight--
			mu.Unlock()
			return dnstest.Refused
		case q.Type == dnsmessage.TypeNS && q.Name == "example.test":
			return dnstest.Reply{NS: hosts}
		case q.Type == dnsmessage.TypeA:
			return dnstest.Reply{A: []string{"127.0.0.1"}}
		}
		return dnstest.Reply{}
	})
	_, port, err := net.SplitHostPort(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	r := Try(context.Background(), "example.test", Options{
		Resolver: srv.Addr, Port: port, Timeout: 5 * time.Second,
		Debug: func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) },
	})
	if r.Tried != servers {
		t.Fatalf("tried %d addresses, want %d (%s)", r.Tried, servers, r.Err)
	}
	mu.Lock()
	defer mu.Unlock()
	if peak != servers {
		t.Errorf("at most %d transfers were in flight at once, want all %d", peak, servers)
	}
	var refused []string
	for _, l := range lines {
		for _, h := range hosts {
			if strings.HasPrefix(l, "-axfr: "+h+" ") {
				refused = append(refused, h)
			}
		}
	}
	if fmt.Sprint(refused) != fmt.Sprint(hosts) {
		t.Errorf("refusals reported for %v, want %v in order", refused, hosts)
	}
}

// transferZone starts a server for example.test with one name server host
// per entry of zones; the host's zone transfer gives that entry's names.
// The hosts share the server's address, so the transfers are told apart by
// the order they arrive in, which the tests do not depend on.
func transferZone(t *testing.T, zones ...[]string) Options {
	t.Helper()
	var hosts []string
	for i := range zones {
		hosts = append(hosts, fmt.Sprintf("ns%d.example.test", i))
	}
	var next atomic.Int64
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch {
		case q.Type == dnsmessage.TypeAXFR:
			return dnstest.Reply{Transfer: zones[int(next.Add(1)-1)%len(zones)]}
		case q.Type == dnsmessage.TypeNS && q.Name == "example.test":
			return dnstest.Reply{NS: hosts}
		case q.Type == dnsmessage.TypeA:
			return dnstest.Reply{A: []string{"127.0.0.1"}}
		}
		return dnstest.Reply{}
	})
	_, port, err := net.SplitHostPort(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	return Options{Resolver: srv.Addr, Port: port, Timeout: 10 * time.Second}
}

// names returns n distinct names under example.test, starting at from.
func names(from, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("h%06d.example.test", from+i)
	}
	return out
}

// infoLines collects an attempt's Info lines.
func infoLines(o *Options) *[]string {
	var mu sync.Mutex
	lines := &[]string{}
	o.Info = func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		*lines = append(*lines, fmt.Sprintf(format, args...))
	}
	return lines
}

// TestTryKeepsAStoppedTransfer covers #510: a transfer stopped at the cap
// on names was still allowed, which is the finding, and its names are used.
func TestTryKeepsAStoppedTransfer(t *testing.T) {
	if testing.Short() {
		t.Skip("transfers more than 100,000 names")
	}
	o := transferZone(t, names(0, dns.MaxTransferNames+1000))
	lines := infoLines(&o)
	r := Try(context.Background(), "example.test", o)
	if len(r.Allowed) != 1 || r.Allowed[0] != "ns0.example.test" || len(r.Names) != dns.MaxTransferNames {
		t.Errorf("allowed %v with %d names (%s); want ns0.example.test and %d", r.Allowed, len(r.Names), r.Err, dns.MaxTransferNames)
	}
	all := strings.Join(*lines, "\n")
	if !strings.Contains(all, "allowed AXFR") || !strings.Contains(all, "it was stopped") {
		t.Errorf("no line says the transfer was allowed and stopped:\n%s", all)
	}
}

// TestTryCapsNamesAcrossNameServers covers #510: the names kept over all
// name servers are bounded like one transfer's, so several servers cannot
// add several times as many candidates.
func TestTryCapsNamesAcrossNameServers(t *testing.T) {
	if testing.Short() {
		t.Skip("transfers 120,000 names")
	}
	const each = 60_000
	o := transferZone(t, names(0, each), names(each, each))
	lines := infoLines(&o)
	r := Try(context.Background(), "example.test", o)
	if len(r.Allowed) != 2 || len(r.Names) != dns.MaxTransferNames {
		t.Errorf("allowed %v with %d names (%s); want both servers and %d names", r.Allowed, len(r.Names), r.Err, dns.MaxTransferNames)
	}
	if want := fmt.Sprintf("only the first %d are used", dns.MaxTransferNames); !strings.Contains(strings.Join(*lines, "\n"), want) {
		t.Errorf("no line says %q:\n%s", want, strings.Join(*lines, "\n"))
	}
}

// TestTryMergesTheSameZone: two name servers that give the same names give
// them once, and nothing is capped.
func TestTryMergesTheSameZone(t *testing.T) {
	o := transferZone(t, names(0, 10), names(0, 10))
	lines := infoLines(&o)
	r := Try(context.Background(), "example.test", o)
	if len(r.Allowed) != 2 || len(r.Names) != 10 || r.Names[0] != "h000000" {
		t.Errorf("allowed %v, names %v (%s); want both servers and the 10 names once", r.Allowed, r.Names, r.Err)
	}
	if all := strings.Join(*lines, "\n"); strings.Contains(all, "are used") {
		t.Errorf("a cap was reported for 10 names:\n%s", all)
	}
}

// TestTrySaysWhenNoNameServerResolves covers #536: when the NS lookup
// answers but none of the hosts has an address, no server was asked, and
// the attempt says so instead of ending as if every server had refused.
func TestTrySaysWhenNoNameServerResolves(t *testing.T) {
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		if q.Type == dnsmessage.TypeNS && q.Name == "example.test" {
			return dnstest.Reply{NS: []string{"ns1.example.test", "ns2.example.test"}}
		}
		return dnstest.NXDomain
	})
	_, port, err := net.SplitHostPort(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	r := Try(context.Background(), "example.test", Options{Resolver: srv.Addr, Port: port, Timeout: 2 * time.Second})
	if want := "none of the name servers of example.test could be resolved"; r.Err != want || r.Tried != 0 {
		t.Errorf("Err %q, tried %d; want %q and no address asked", r.Err, r.Tried, want)
	}
	r = Try(context.Background(), "example.test", Options{Resolver: srv.Addr, Port: port, Timeout: 2 * time.Second,
		Skip: func(host string) bool { return strings.HasSuffix(host, ".example.test") }})
	if want := "all name servers of example.test are out of scope"; r.Err != want {
		t.Errorf("Err %q with every name server excluded, want %q", r.Err, want)
	}
}

// TestNameServersResolvesHostsAtOnce covers #544: the name server hosts'
// addresses are looked up at the same time, and come back in the order of
// the NS records. The server answers no address query until every host has
// been asked for one, so hosts resolved in turn would each wait in vain;
// nothing is measured against the clock.
func TestNameServersResolvesHostsAtOnce(t *testing.T) {
	const servers = 6
	var hosts []string
	for i := range servers {
		hosts = append(hosts, fmt.Sprintf("ns%d.example.test", i))
	}
	var (
		mu    sync.Mutex
		asked = map[string]bool{}
		all   = make(chan struct{})
		alone atomic.Bool
	)
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch q.Type {
		case dnsmessage.TypeNS:
			return dnstest.Reply{NS: hosts}
		case dnsmessage.TypeA:
			mu.Lock()
			if !asked[q.Name] {
				asked[q.Name] = true
				if len(asked) == servers {
					close(all)
				}
			}
			mu.Unlock()
			select {
			case <-all:
			case <-time.After(5 * time.Second):
				alone.Store(true) // the other hosts were not asked meanwhile
			}
			return dnstest.Reply{A: []string{"127.0.0.1"}}
		}
		return dnstest.Reply{}
	})
	resolver := dns.NewResolver(30*time.Second, srv.Addr)
	got, queries, err := NameServers(context.Background(), resolver, "example.test", Options{Timeout: 30 * time.Second})
	if err != nil || len(got) != servers {
		t.Fatalf("NameServers = %v (%v), want %d servers", got, err, servers)
	}
	for i, ns := range got {
		if ns.Host != hosts[i] {
			t.Errorf("server %d is %s, want %s: the NS order is lost", i, ns.Host, hosts[i])
		}
	}
	if alone.Load() {
		t.Error("a host's lookup waited for the others in vain: they were resolved one after another")
	}
	if want := int64(1 + 2*servers); queries != want {
		t.Errorf("%d queries counted, want %d (the NS lookup, and A and AAAA per host)", queries, want)
	}
}

// TestNameServersErrors covers #521: a caller tells a lookup that got no
// answer from one that found no name servers with errors.Is, and the
// messages keep their wording.
func TestNameServersErrors(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply dnstest.Reply
		want  error
		text  string
	}{
		{"no answer", dnstest.Dropped, ErrLookupFailed, "name server lookup failed: "},
		{"no NS records", dnstest.Reply{}, ErrNoNameServers, "no name servers found for example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := dnstest.Start(t, func(dnstest.Query) dnstest.Reply { return tc.reply })
			resolver := dns.NewResolver(300*time.Millisecond, srv.Addr)
			_, _, err := NameServers(context.Background(), resolver, "example.test", Options{Timeout: 300 * time.Millisecond})
			if !errors.Is(err, tc.want) || !strings.HasPrefix(err.Error(), tc.text) {
				t.Errorf("err %v, want %v starting %q", err, tc.want, tc.text)
			}
			other := ErrNoNameServers
			if errors.Is(tc.want, ErrNoNameServers) {
				other = ErrLookupFailed
			}
			if errors.Is(err, other) {
				t.Errorf("err %v also matches %v", err, other)
			}
		})
	}
}
