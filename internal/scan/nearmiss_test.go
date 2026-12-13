package scan

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/dnstest"
)

// TestIsWildcardAnswer covers every branch of the near-miss revalidation
// added for #48 (#169), against the in-repo DNS server. Every name under
// example.com answers like a rotating wildcard pool: A 192.0.2.2 and
// 192.0.2.3, while the fingerprint from preflight only saw 192.0.2.1 and
// 192.0.2.2.
func TestIsWildcardAnswer(t *testing.T) {
	srv := dnstest.Start(t, func(dnstest.Query) dnstest.Reply {
		return dnstest.Reply{A: []string{"192.0.2.2", "192.0.2.3"}}
	})
	a := func(ips ...string) []dns.Record {
		var out []dns.Record
		for _, ip := range ips {
			out = append(out, dns.Record{Type: "A", Value: ip})
		}
		return out
	}
	live := Config{
		Resolver: dns.NewResolver(2*time.Second, srv.Addr), DNSServer: srv.Addr,
		Timeout: 2 * time.Second, Attempts: 1, Types: []string{"A"},
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	for _, c := range []struct {
		name    string
		cfg     Config
		ctx     context.Context
		records []dns.Record
		want    bool
		probes  int64 // queries the check may send
		grows   bool  // the fingerprint learns the pool's third address
	}{
		{name: "covered", cfg: live, records: a("192.0.2.1"), want: true},
		{name: "nothing shared: a real name, no probes", cfg: live, records: a("198.51.100.7"), want: false},
		{name: "near miss the pool explains", cfg: live, records: a("192.0.2.2", "192.0.2.3"), want: true, probes: 1, grows: true},
		{name: "real name sharing one record", cfg: live, records: a("192.0.2.2", "198.51.100.7"), want: false, probes: nearMissProbes, grows: true},
		{name: "cancelled mid-check keeps the result", cfg: live, ctx: canceled, records: a("192.0.2.2", "198.51.100.7"), want: false},
		{name: "simulated runs never probe", cfg: Config{Simulate: true}, records: a("192.0.2.2", "198.51.100.7"), want: false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := c.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			fp := newFingerprint(a("192.0.2.1", "192.0.2.2"))
			before := srv.Queries()
			if got := isWildcardAnswer(ctx, c.cfg, fp, "host.example.com", c.records); got != c.want {
				t.Errorf("isWildcardAnswer = %v, want %v", got, c.want)
			}
			if sent := srv.Queries() - before; sent != c.probes {
				t.Errorf("%d probe queries, want %d", sent, c.probes)
			}
			if grew := len(fp.records()) > 2; grew != c.grows {
				t.Errorf("fingerprint %v, grown = %v, want %v", fp.records(), grew, c.grows)
			}
		})
	}
}

// TestFingerprintBounds: the fingerprint keeps at most maxFingerprint
// records, and once it is full, or the near-miss probes are spent, no
// more probes are allowed and the reason is told once.
func TestFingerprintBounds(t *testing.T) {
	var recs []dns.Record
	for i := range maxFingerprint + 10 {
		recs = append(recs, dns.Record{Type: "A", Value: fmt.Sprintf("10.%d.%d.1", i/256, i%256)})
	}
	fp := newFingerprint(recs[:10])
	var told []string
	fp.stopped = func(why string) { told = append(told, why) }
	fp.probeLimit = 3
	for range 3 {
		if !fp.takeProbe() {
			t.Fatal("a probe within the limit was refused")
		}
	}
	for range 2 {
		if fp.takeProbe() {
			t.Error("a probe past the limit was allowed")
		}
	}
	if len(told) != 1 || !strings.Contains(told[0], "3 near-miss probes") {
		t.Errorf("told %q, want the probe limit once", told)
	}

	fp = newFingerprint(recs)
	told = nil
	fp.stopped = func(why string) { told = append(told, why) }
	if n := len(fp.records()); n != maxFingerprint {
		t.Errorf("fingerprint holds %d records, want %d", n, maxFingerprint)
	}
	if covered, _ := fp.match(recs[:1]); !covered {
		t.Error("a record kept before the cap no longer matches")
	}
	if fp.takeProbe() || len(told) != 1 || !strings.Contains(told[0], "holds 4096 records") {
		t.Errorf("full fingerprint: told %q", told)
	}
}

// TestForcedScanOfFreshWildcardAnswers: under -force, a wildcard that
// answers every name with one fixed address and fresh random ones makes
// every candidate a near miss. The fingerprint stays within maxFingerprint
// records and the -stats output with it, the near-miss probes stop at
// their bound (MaxQueries when that is lower), and a notice says once that
// later near misses are reported unfiltered.
func TestForcedScanOfFreshWildcardAnswers(t *testing.T) {
	for _, tc := range []struct {
		name       string
		fresh      int // fresh addresses per answer
		maxQueries int
		probes     int64 // the most near-miss probes
		why        string
	}{
		{name: "fingerprint fills", fresh: 60, probes: 0, why: "holds 4096 records"},
		{name: "probes run out", fresh: 2, probes: maxNearMissProbes, why: "1024 near-miss probes"},
		{name: "max queries", fresh: 2, maxQueries: 50, probes: 50, why: "{max_queries} 50 near-miss probes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := dnstest.Start(t, func(dnstest.Query) dnstest.Reply {
				a := []string{"192.0.2.1"}
				for range tc.fresh {
					a = append(a, fmt.Sprintf("10.%d.%d.%d", rand.IntN(256), rand.IntN(256), rand.IntN(256)))
				}
				return dnstest.Reply{A: a}
			})
			var entries []string
			for i := range 1200 {
				entries = append(entries, fmt.Sprintf("w%d", i))
			}
			cfg := Config{Domain: "example.com", Entries: entries, Concurrency: 20, Attempts: 1, Timeout: 2 * time.Second,
				Types: []string{"A"}, Force: true, MaxQueries: tc.maxQueries}
			cfg.DNSServer, cfg.Resolver = srv.Addr, dns.NewResolver(2*time.Second, srv.Addr)
			events := make(chan Event, 256)
			go Run(context.Background(), cfg, events)
			var done *Event
			var notices []string
			for ev := range events {
				switch ev.Kind {
				case EventNotice:
					if strings.Contains(ev.Message, "near-miss probes stopped") {
						notices = append(notices, ev.Message)
					}
				case EventDone:
					e := ev
					done = &e
				}
			}
			if done == nil {
				t.Fatal("no done event")
			}
			if n := len(done.Stats.Fingerprint); n > maxFingerprint {
				t.Errorf("fingerprint of %d records, more than %d", n, maxFingerprint)
			}
			tested := int64(len(entries))
			if tc.maxQueries > 0 {
				tested = int64(tc.maxQueries)
			}
			// The preflight query, the root's fingerprint probes, the names
			// tested and the near-miss probes.
			if most := 1 + 128 + tested + tc.probes; srv.Queries() > most {
				t.Errorf("%d queries, want at most %d", srv.Queries(), most)
			}
			if len(notices) != 1 || !strings.Contains(notices[0], tc.why) || !strings.Contains(notices[0], "unfiltered") {
				t.Errorf("notices %q, want one naming %q", notices, tc.why)
			}
		})
	}
}
