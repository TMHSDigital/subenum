package dns_test

import (
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/dnssecwire"
	"github.com/TMHSDigital/subenum/internal/dnsserver"
	"github.com/TMHSDigital/subenum/internal/labzone"
)

// TestCollectNSEC3 covers #477: the collection closes the lab's NSEC3 ring
// without asking about any of its names, and the hashes it gathered are
// exactly the zone's owners: the apex, every name, and their ancestors
// (build-farm, the empty non-terminal above qa.build-farm).
func TestCollectNSEC3(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "examples", "labs", "lab8-nsec-walk.zone"))
	if err != nil {
		t.Fatal(err)
	}
	zone, err := labzone.Parse(strings.NewReader(strings.Replace(string(data), "$DNSSEC nsec", "$DNSSEC nsec3", 1)))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := dnsserver.Listen(dnsserver.Options{}, zone.Handler([]string{"lab.example"}))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	chain := dns.CollectNSEC3(context.Background(), srv.Addr, "lab.example", dnssecwire.Recommended, dns.CollectOptions{Timeout: 2 * time.Second, MaxQueries: 500})
	if !chain.Complete || chain.Stop != "" {
		t.Fatalf("chain complete %v, stop %q after %d queries", chain.Complete, chain.Stop, chain.Queries)
	}
	owners := []string{"lab.example", "ns1.lab.example", "www.lab.example", "mail.lab.example", "vpn.lab.example",
		"payroll-archive.lab.example", "qa.build-farm.lab.example", "build-farm.lab.example"}
	if len(chain.Hashes) != len(owners) {
		t.Errorf("%d hashes, want %d", len(chain.Hashes), len(owners))
	}
	for _, o := range owners {
		if !chain.Has(dnssecwire.Hash(o, dnssecwire.Recommended)) {
			t.Errorf("chain lacks %s", o)
		}
	}
	if chain.Has(dnssecwire.Hash("nope.lab.example", dnssecwire.Recommended)) {
		t.Error("chain holds a name the zone does not")
	}

	// A budget smaller than the ring stops it, with the hashes so far.
	part := dns.CollectNSEC3(context.Background(), srv.Addr, "lab.example", dnssecwire.Recommended, dns.CollectOptions{Timeout: 2 * time.Second, MaxQueries: 1})
	if part.Complete || !strings.Contains(part.Stop, "limit of 1 queries") || part.Queries != 1 {
		t.Errorf("one query: %+v", part)
	}
}

// nsec3Server answers every query with h, counting the queries that reach it.
func nsec3Server(t *testing.T, h func(q dnsserver.Query, n int64) dnsserver.Reply) (string, *atomic.Int64) {
	t.Helper()
	var n atomic.Int64
	srv, err := dnsserver.Listen(dnsserver.Options{}, func(q dnsserver.Query) dnsserver.Reply {
		return h(q, n.Add(1))
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return srv.Addr, &n
}

// spanReply denies q's name with one fresh NSEC3 record proving a one-step
// span empty, so the ring never closes.
func spanReply(dnsserver.Query) dnsserver.Reply {
	return dnsserver.Reply{RCode: dnsmessage.RCodeNameError, NSEC3: []dnsserver.NSEC3{spanRecord("example.test")}}
}

// spanRecord is a random NSEC3 record of zone whose next hash is one step
// after its owner. The owner's last bit is clear so the step never wraps
// round (#611): a record whose next sorts before its owner is the ring's
// last, and proves empty everything above the owner and below the next,
// leaving no name to ask about.
func spanRecord(zone string) dnsserver.NSEC3 {
	var rec dnsserver.NSEC3
	rec.Zone = zone
	_, _ = rand.Read(rec.Hash[:])
	rec.Hash[dnssecwire.HashSize-1] &^= 1
	rec.Next = rec.Hash
	rec.Next[dnssecwire.HashSize-1]++
	return rec
}

// TestCollectNSEC3Stops covers #554: every bound that ends a collection
// before the ring closes stops it within its query budget, says why, and
// keeps what was gathered.
func TestCollectNSEC3Stops(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		opts    dns.CollectOptions
		reply   func(q dnsserver.Query, n int64) dnsserver.Reply
		stop    string
		queries int64 // the most queries the server may see
		hashes  int   // the fewest hashes kept
	}{
		{name: "canceled", ctx: canceled, reply: func(q dnsserver.Query, _ int64) dnsserver.Reply { return spanReply(q) },
			stop: context.Canceled.Error()},
		{name: "deadline passed", opts: dns.CollectOptions{Deadline: time.Now().Add(-time.Second)},
			reply: func(q dnsserver.Query, _ int64) dnsserver.Reply { return spanReply(q) }, stop: "the time budget ran out"},
		{name: "answers without records", reply: func(dnsserver.Query, int64) dnsserver.Reply { return dnsserver.NXDomain },
			stop: "added no NSEC3 record", queries: 20},
		{name: "truncated answers count their TCP retry", opts: dns.CollectOptions{MaxQueries: 3},
			reply: func(q dnsserver.Query, _ int64) dnsserver.Reply {
				r := spanReply(q)
				r.Truncate = true
				return r
			}, stop: "limit of 3 queries", queries: 3, hashes: 1},
		{name: "server failure keeps the hashes", reply: func(q dnsserver.Query, n int64) dnsserver.Reply {
			if n > 2 {
				return dnsserver.ServFail
			}
			return spanReply(q)
		}, stop: "the server answered", queries: 3, hashes: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, n := nsec3Server(t, tc.reply)
			ctx := tc.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			if tc.opts.Timeout == 0 {
				tc.opts.Timeout = 2 * time.Second
			}
			c := dns.CollectNSEC3(ctx, addr, "example.test", dnssecwire.Recommended, tc.opts)
			if c.Complete || !strings.Contains(c.Stop, tc.stop) {
				t.Fatalf("complete %v, stop %q; want %q", c.Complete, c.Stop, tc.stop)
			}
			if got := n.Load(); got > tc.queries || c.Queries > max(tc.queries, 0) {
				t.Errorf("server saw %d queries, collection counted %d; want at most %d", got, c.Queries, tc.queries)
			}
			if len(c.Hashes) < tc.hashes {
				t.Errorf("kept %d hashes, want at least %d", len(c.Hashes), tc.hashes)
			}
		})
	}
}

// TestCollectNSEC3Retries covers #554: with Attempts 2 a dropped query is
// sent again and the collection goes on; with 1 the timeout ends it.
func TestCollectNSEC3Retries(t *testing.T) {
	reply := func(q dnsserver.Query, n int64) dnsserver.Reply {
		if n == 1 {
			return dnsserver.Dropped
		}
		return spanReply(q)
	}
	addr, _ := nsec3Server(t, reply)
	c := dns.CollectNSEC3(context.Background(), addr, "example.test", dnssecwire.Recommended,
		dns.CollectOptions{Timeout: 300 * time.Millisecond, Attempts: 2, MaxQueries: 4})
	if !strings.Contains(c.Stop, "limit of 4 queries") || len(c.Hashes) != 3 {
		t.Errorf("Attempts 2: stop %q with %d hashes; want the query limit with 3", c.Stop, len(c.Hashes))
	}
	addr, _ = nsec3Server(t, reply)
	c = dns.CollectNSEC3(context.Background(), addr, "example.test", dnssecwire.Recommended,
		dns.CollectOptions{Timeout: 300 * time.Millisecond, Attempts: 1, MaxQueries: 4})
	if c.Stop == "" || strings.Contains(c.Stop, "limit") || c.Queries != 1 {
		t.Errorf("Attempts 1: stop %q after %d queries; want the timeout after 1", c.Stop, c.Queries)
	}
}

// TestCollectNSEC3KeepsADenialsRecords: an answer adds at most the three
// NSEC3 records a denial of existence needs, and only records of the
// zone's own chain (owners directly under it).
func TestCollectNSEC3KeepsADenialsRecords(t *testing.T) {
	var (
		mu      sync.Mutex
		outside [][dnssecwire.HashSize]byte
	)
	addr, _ := nsec3Server(t, func(dnsserver.Query, int64) dnsserver.Reply {
		recs := make([]dnsserver.NSEC3, 10)
		for i := range recs {
			recs[i] = spanRecord("example.test")
			if i < 2 {
				recs[i].Zone = "other.test"
				mu.Lock()
				outside = append(outside, recs[i].Hash)
				mu.Unlock()
			}
		}
		return dnsserver.Reply{RCode: dnsmessage.RCodeNameError, NSEC3: recs}
	})
	chain := dns.CollectNSEC3(context.Background(), addr, "example.test", dnssecwire.Recommended, dns.CollectOptions{Timeout: 2 * time.Second, MaxQueries: 5})
	if chain.Queries != 5 || len(chain.Hashes) != 15 {
		t.Fatalf("%d queries kept %d hashes, want 5 keeping 3 each", chain.Queries, len(chain.Hashes))
	}
	mu.Lock()
	defer mu.Unlock()
	for _, h := range outside {
		if chain.Has(h) {
			t.Fatal("kept a record whose owner is not under the zone")
		}
	}
}
