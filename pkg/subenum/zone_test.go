package subenum_test

import (
	"context"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/internal/labzone"
	"github.com/TMHSDigital/subenum/internal/libhook"
	"github.com/TMHSDigital/subenum/pkg/subenum"
)

// zoneServer serves example.test from one local server that is also its
// only name server, allows AXFR when allow is set, and signs negative
// answers with denial. It points the package's transfers at its port.
func zoneServer(t *testing.T, allow bool, denial string) *dnstest.Server {
	t.Helper()
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch {
		case q.Type == dnsmessage.TypeAXFR && q.Name == "example.test":
			if !allow {
				return dnstest.Refused
			}
			return dnstest.Reply{Transfer: []string{"www.example.test", "admin-legacy.example.test"}}
		case q.Type == dnsmessage.TypeNS && q.Name == "example.test":
			return dnstest.Reply{NS: []string{"ns1.example.test"}}
		case q.Name == "ns1.example.test" && q.Type == dnsmessage.TypeA:
			return dnstest.Reply{A: []string{"127.0.0.1"}}
		case q.Name == "ns1.example.test":
			return dnstest.Reply{}
		case q.Name == "admin-legacy.example.test" && q.Type == dnsmessage.TypeA:
			return dnstest.Reply{A: []string{"192.0.2.10"}}
		case q.Name == "admin-legacy.example.test":
			return dnstest.Reply{}
		}
		return dnstest.Reply{RCode: dnsmessage.RCodeNameError, Denial: denial}
	})
	_, port, err := net.SplitHostPort(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(subenum.SetZonePort(port))
	return srv
}

// TestProbeZone covers #314: the library reports an allowed transfer, its
// names and a walkable zone, as the CLI's -axfr does.
func TestProbeZone(t *testing.T) {
	srv := zoneServer(t, true, "nsec")
	info, err := subenum.ProbeZone(context.Background(), "Example.test.", subenum.ZoneOptions{Resolver: srv.Addr})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"admin-legacy", "www"}; !slices.Equal(info.Names, want) {
		t.Errorf("Names = %q, want %q", info.Names, want)
	}
	if want := []string{"ns1.example.test"}; !slices.Equal(info.TransferAllowed, want) {
		t.Errorf("TransferAllowed = %q, want %q", info.TransferAllowed, want)
	}
	if info.Denial != "nsec" {
		t.Errorf("Denial = %q, want nsec", info.Denial)
	}
}

// TestProbeZoneRefused: a refused transfer, the usual configuration, is
// not an error.
func TestProbeZoneRefused(t *testing.T) {
	srv := zoneServer(t, false, "nsec3")
	info, err := subenum.ProbeZone(context.Background(), "example.test", subenum.ZoneOptions{Resolver: srv.Addr})
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Names) != 0 || len(info.TransferAllowed) != 0 || info.Denial != "nsec3" {
		t.Errorf("info = %+v, want no names, no allowed servers and nsec3", info)
	}
	if n := srv.QueriesFor("example.test", dnsmessage.TypeAXFR); n != 1 {
		t.Errorf("AXFR queries = %d, want 1", n)
	}
}

// TestZoneTransferSource: the transfer's names are scanned like any other
// source's, and only those that resolve are reported.
func TestZoneTransferSource(t *testing.T) {
	srv := zoneServer(t, true, "")
	results, _, err := subenum.Scan(context.Background(), subenum.Config{
		Domain:   "example.test",
		Words:    []string{"mail"},
		Resolver: srv.Addr,
		Types:    []string{"A"},
		Timeout:  10 * time.Second, // no flake under full-suite load (#452)
		Attempts: 2,
		Sources:  []subenum.Source{subenum.ZoneTransfer(subenum.ZoneOptions{Resolver: srv.Addr})},
	})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range results {
		names = append(names, r.Name)
	}
	if want := []string{"admin-legacy.example.test"}; !slices.Equal(names, want) {
		t.Errorf("results = %q, want %q", names, want)
	}
	if len(results) == 1 && !slices.Equal(results[0].Sources, []string{"axfr"}) {
		t.Errorf("sources = %q, want [axfr], as the CLI labels a zone transfer (#273)", results[0].Sources)
	}
}

// TestZoneTransferSourceExclude covers #372: a Domain that Exclude rules out
// gets no zone transfer and no query at all, and a name server it rules out
// is neither resolved nor asked for a transfer.
func TestZoneTransferSourceExclude(t *testing.T) {
	for name, exclude := range map[string]string{"domain": "example.test", "name server": "ns1.example.test"} {
		srv := zoneServer(t, true, "")
		_, _, _ = subenum.Scan(context.Background(), subenum.Config{
			Domain:   "example.test",
			Words:    []string{"mail"},
			Resolver: srv.Addr,
			Types:    []string{"A"},
			Timeout:  10 * time.Second, // no flake under full-suite load (#452)
			Attempts: 2,
			Exclude:  []string{exclude},
			Sources:  []subenum.Source{subenum.ZoneTransfer(subenum.ZoneOptions{Resolver: srv.Addr})},
		})
		if name == "domain" {
			if n := srv.Queries(); n != 0 {
				t.Errorf("%s: %d queries for an excluded Domain, want 0", name, n)
			}
			continue
		}
		if n := srv.QueriesFor("ns1.example.test", dnsmessage.TypeA) + srv.QueriesFor("ns1.example.test", dnsmessage.TypeAAAA); n != 0 {
			t.Errorf("%s: the excluded name server was looked up %d times, want 0", name, n)
		}
		if n := srv.QueriesFor("example.test", dnsmessage.TypeAXFR); n != 0 {
			t.Errorf("%s: AXFR queries = %d, want 0", name, n)
		}
	}
}

// TestProbeZoneErrors: bad options and a domain without name servers are
// errors.
func TestProbeZoneErrors(t *testing.T) {
	srv := zoneServer(t, true, "")
	for name, tc := range map[string]struct {
		domain string
		opts   subenum.ZoneOptions
	}{
		"bad domain":     {"not a domain", subenum.ZoneOptions{Resolver: srv.Addr}},
		"bad resolver":   {"example.test", subenum.ZoneOptions{Resolver: "nonsense:"}},
		"negative":       {"example.test", subenum.ZoneOptions{Resolver: srv.Addr, Timeout: -1}},
		"no nameservers": {"other.test", subenum.ZoneOptions{Resolver: srv.Addr}},
	} {
		if _, err := subenum.ProbeZone(context.Background(), tc.domain, tc.opts); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// walkZone serves example.test from a lab zone signed with plain NSEC,
// whose only name server is the server itself, and points the package's
// probe and walk at its port.
func walkZone(t *testing.T) *dnstest.Server {
	t.Helper()
	z, err := labzone.Parse(strings.NewReader("$DNSSEC nsec\n@ NS ns1\nns1 A 127.0.0.1\nadmin-legacy A 192.0.2.10\nsecret A 192.0.2.11\n"))
	if err != nil {
		t.Fatal(err)
	}
	srv := dnstest.Start(t, z.Handler([]string{"example.test"}))
	_, port, err := net.SplitHostPort(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(subenum.SetZonePort(port))
	return srv
}

// TestProbeZoneWalkNSEC covers #437: with WalkNSEC, ProbeZone lists a
// plain-NSEC zone's names, and MaxQueries stops the walk with a reason.
func TestProbeZoneWalkNSEC(t *testing.T) {
	srv := walkZone(t)
	info, err := subenum.ProbeZone(context.Background(), "example.test", subenum.ZoneOptions{Resolver: srv.Addr, WalkNSEC: true})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"admin-legacy", "ns1", "secret"}; !slices.Equal(info.Walked, want) || info.WalkStop != "" || info.Denial != "nsec" {
		t.Errorf("info = %+v, want Walked %q, no WalkStop and nsec", info, want)
	}
	info, err = subenum.ProbeZone(context.Background(), "example.test", subenum.ZoneOptions{Resolver: srv.Addr, WalkNSEC: true, MaxQueries: 2})
	if err != nil || len(info.Walked) != 2 || !strings.Contains(info.WalkStop, "limit of 2 queries") {
		t.Errorf("MaxQueries 2: info = %+v, err %v", info, err)
	}
	if _, err := subenum.ProbeZone(context.Background(), "example.test", subenum.ZoneOptions{Resolver: srv.Addr, Rate: -1}); err == nil {
		t.Error("a negative Rate is not an error")
	}
}

// TestNSECWalkSource covers #437: the walk's names are scanned like any
// other source's, labelled nsec, without a zone transfer, and Exclude keeps
// a name out.
func TestNSECWalkSource(t *testing.T) {
	srv := walkZone(t)
	results, _, err := subenum.Scan(context.Background(), subenum.Config{
		Domain:   "example.test",
		Words:    []string{"mail"},
		Resolver: srv.Addr,
		Types:    []string{"A"},
		Timeout:  10 * time.Second, // no flake under full-suite load (#452)
		Attempts: 2,
		Exclude:  []string{"secret.example.test"},
		Sources:  []subenum.Source{subenum.NSECWalk(subenum.ZoneOptions{Resolver: srv.Addr})},
	})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range results {
		names = append(names, r.Name)
		if !slices.Equal(r.Sources, []string{"nsec"}) {
			t.Errorf("%s: sources = %q, want [nsec]", r.Name, r.Sources)
		}
	}
	slices.Sort(names)
	if want := []string{"admin-legacy.example.test", "ns1.example.test"}; !slices.Equal(names, want) {
		t.Errorf("results = %q, want %q", names, want)
	}
	if n := srv.QueriesFor("example.test", dnsmessage.TypeAXFR); n != 0 {
		t.Errorf("AXFR queries = %d, want 0", n)
	}
}

// TestZoneSourceNames covers #486: ZoneTransfer and NSECWalk used directly
// as sources, outside Scan, return the zone's names; a refused transfer
// gives no names and no error, and a bad resolver or a negative Rate is an
// error.
func TestZoneSourceNames(t *testing.T) {
	ctx := context.Background()
	srv := zoneServer(t, true, "")
	names, err := subenum.ZoneTransfer(subenum.ZoneOptions{Resolver: srv.Addr}).Names(ctx, "example.test")
	if want := []string{"admin-legacy", "www"}; err != nil || !slices.Equal(names, want) {
		t.Errorf("ZoneTransfer Names = %q, %v; want %q", names, err, want)
	}
	if _, err := subenum.ZoneTransfer(subenum.ZoneOptions{Resolver: "nonsense:"}).Names(ctx, "example.test"); err == nil {
		t.Error("ZoneTransfer Names with a bad resolver: no error")
	}

	refused := zoneServer(t, false, "")
	names, err = subenum.ZoneTransfer(subenum.ZoneOptions{Resolver: refused.Addr}).Names(ctx, "example.test")
	if err != nil || len(names) != 0 {
		t.Errorf("refused ZoneTransfer Names = %q, %v; want no names and no error", names, err)
	}

	walk := walkZone(t)
	names, err = subenum.NSECWalk(subenum.ZoneOptions{Resolver: walk.Addr}).Names(ctx, "example.test")
	if want := []string{"admin-legacy", "ns1", "secret"}; err != nil || !slices.Equal(names, want) {
		t.Errorf("NSECWalk Names = %q, %v; want %q", names, err, want)
	}
	if n := walk.QueriesFor("example.test", dnsmessage.TypeAXFR); n != 0 {
		t.Errorf("NSECWalk Names sent %d AXFR queries, want 0", n)
	}
	if _, err := subenum.NSECWalk(subenum.ZoneOptions{Resolver: walk.Addr, Rate: -1}).Names(ctx, "example.test"); err == nil {
		t.Error("NSECWalk Names with a negative Rate: no error")
	}
}

// TestProbeZoneWalkAttempts covers #541: ZoneOptions.Attempts lets the NSEC
// walk send a step again when the network fails, as the CLI's -attempts
// does. With one try a dropped packet ends the walk; with two it lists the
// zone.
func TestProbeZoneWalkAttempts(t *testing.T) {
	z, err := labzone.Parse(strings.NewReader("$DNSSEC nsec\n@ NS ns1\nns1 A 127.0.0.1\nadmin-legacy A 192.0.2.10\nsecret A 192.0.2.11\n"))
	if err != nil {
		t.Fatal(err)
	}
	answer := z.Handler([]string{"example.test"})
	var dropped atomic.Bool
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		// The step after admin-legacy is lost once.
		if q.Name == "\x00.admin-legacy.example.test" && dropped.CompareAndSwap(false, true) {
			return dnstest.Dropped
		}
		return answer(q)
	})
	_, port, err := net.SplitHostPort(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(subenum.SetZonePort(port))
	opts := subenum.ZoneOptions{Resolver: srv.Addr, WalkNSEC: true, Timeout: 300 * time.Millisecond}

	info, err := subenum.ProbeZone(context.Background(), "example.test", opts)
	if err != nil || info.WalkStop == "" || len(info.Walked) >= 3 {
		t.Errorf("one try: info = %+v, err %v; want the walk stopped by the lost step", info, err)
	}
	dropped.Store(false)
	opts.Attempts = 2
	info, err = subenum.ProbeZone(context.Background(), "example.test", opts)
	if want := []string{"admin-legacy", "ns1", "secret"}; err != nil || !slices.Equal(info.Walked, want) || info.WalkStop != "" {
		t.Errorf("two tries: info = %+v, err %v; want Walked %q and no WalkStop", info, err, want)
	}
	opts.Attempts = -1
	if _, err := subenum.ProbeZone(context.Background(), "example.test", opts); err == nil || !strings.Contains(err.Error(), "Attempts") {
		t.Errorf("a negative Attempts: err = %v", err)
	}
}

// TestNSEC3CollectSource covers #608: NSEC3Collect, the source behind the
// CLI's -nsec3-collect, gathers an NSEC3-signed zone's chain without a zone
// transfer and adds no names; the candidates whose hash the chain holds are
// tested first and name nsec3 among their sources. Used directly, it gives
// no names. A permute pass tests only the variants the complete chain holds.
// A zone signed with plain NSEC is not collected and is no error.
func TestNSEC3CollectSource(t *testing.T) {
	z, err := labzone.Parse(strings.NewReader("$DNSSEC nsec3\n@ NS ns1\nns1 A 127.0.0.1\nadmin-legacy A 192.0.2.10\nsecret A 192.0.2.11\n"))
	if err != nil {
		t.Fatal(err)
	}
	srv := dnstest.Start(t, z.Handler([]string{"example.test"}))
	_, port, err := net.SplitHostPort(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(subenum.SetZonePort(port))
	// With room for one name, the one tested is the chain's, though it is
	// the wordlist's last.
	results, stats, err := subenum.Scan(context.Background(), subenum.Config{
		Domain:     "example.test",
		Words:      []string{"mail", "www", "admin-legacy"},
		Resolver:   srv.Addr,
		Types:      []string{"A"},
		Timeout:    10 * time.Second, // no flake under full-suite load (#452)
		Attempts:   2,
		MaxQueries: 1,
		Sources:    []subenum.Source{subenum.NSEC3Collect(subenum.ZoneOptions{Resolver: srv.Addr})},
	})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range results {
		names = append(names, r.Name)
		if want := []string{"wordlist", "nsec3"}; !slices.Equal(r.Sources, want) {
			t.Errorf("%s: sources = %q, want %q", r.Name, r.Sources, want)
		}
	}
	if want := []string{"admin-legacy.example.test"}; !slices.Equal(names, want) {
		t.Errorf("results = %q, want %q", names, want)
	}
	if stats.Total() != 1 || stats.Skipped != 2 || len(stats.SourcesFailed) != 0 {
		t.Errorf("stats = %+v, want 1 name tested, 2 skipped and no failed source", stats)
	}
	if n := srv.QueriesFor("example.test", dnsmessage.TypeAXFR); n != 0 {
		t.Errorf("AXFR queries = %d, want 0", n)
	}
	if got, err := subenum.NSEC3Collect(subenum.ZoneOptions{Resolver: srv.Addr}).Names(context.Background(), "example.test"); err != nil || len(got) != 0 {
		t.Errorf("Names = %q, %v; want no names and no error", got, err)
	}

	// The permute pass the MCP server runs through libhook tests only the
	// variants the complete chain holds (#477, #608).
	pz, err := labzone.Parse(strings.NewReader("$DNSSEC nsec3\n@ NS ns1\nns1 A 127.0.0.1\nadmin-legacy A 192.0.2.10\nadmin-legacy-dev A 192.0.2.12\n"))
	if err != nil {
		t.Fatal(err)
	}
	psrv := dnstest.Start(t, pz.Handler([]string{"example.test"}))
	_, pport, err := net.SplitHostPort(psrv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(subenum.SetZonePort(pport))
	perm := &libhook.Permutation{}
	events, err := libhook.Run[subenum.Config, subenum.Event](context.Background(), subenum.Config{
		Domain: "example.test", Words: []string{"mail", "www", "admin-legacy"}, Resolver: psrv.Addr, Types: []string{"A"},
		Timeout: 10 * time.Second, Attempts: 2,
		Sources: []subenum.Source{subenum.NSEC3Collect(subenum.ZoneOptions{Resolver: psrv.Addr})},
	}, libhook.Hooks{Permute: perm})
	if err != nil {
		t.Fatal(err)
	}
	names = nil
	for ev := range events {
		if ev.Kind == subenum.KindResult {
			names = append(names, ev.Result.Name)
		}
	}
	if !slices.Contains(names, "admin-legacy-dev.example.test") {
		t.Errorf("permute results = %q, want the variant admin-legacy-dev.example.test", names)
	}
	if perm.Candidates != 1 || !slices.ContainsFunc(perm.Notices, func(n string) bool {
		return strings.HasPrefix(n, "the NSEC3 chain is complete; testing only the 1 of ")
	}) {
		t.Errorf("permute pass: %d candidates, notices %q; want the 1 variant the chain holds", perm.Candidates, perm.Notices)
	}

	walk := walkZone(t)
	results, stats, err = subenum.Scan(context.Background(), subenum.Config{
		Domain: "example.test", Words: []string{"admin-legacy"}, Resolver: walk.Addr, Types: []string{"A"},
		Timeout: 10 * time.Second, Attempts: 2,
		Sources: []subenum.Source{subenum.NSEC3Collect(subenum.ZoneOptions{Resolver: walk.Addr})},
	})
	if err != nil || len(results) != 1 || !slices.Equal(results[0].Sources, []string{"wordlist"}) || len(stats.SourcesFailed) != 0 {
		t.Errorf("plain NSEC zone: results %+v, failed %v, err %v", results, stats.SourcesFailed, err)
	}
}
