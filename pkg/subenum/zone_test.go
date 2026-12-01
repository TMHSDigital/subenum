package subenum_test

import (
	"context"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/internal/labzone"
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
