package dns

import (
	"context"
	"encoding/base32"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dnssecwire"
)

// hashOf is a hash whose first two bytes are hi and lo and the rest zero.
func hashOf(hi, lo byte) (h [dnssecwire.HashSize]byte) {
	h[0], h[1] = hi, lo
	return h
}

// testRing is a ring holding the given owner -> next edges.
func testRing(edges ...[2][dnssecwire.HashSize]byte) *ring {
	r := &ring{next: map[[dnssecwire.HashSize]byte][dnssecwire.HashSize]byte{}}
	for _, e := range edges {
		r.add(e[0], e[1])
	}
	return r
}

// TestRingClosed: the ring is closed only when following the next hashes
// from the first owner visits every owner and comes back; a cycle that
// leaves the first owner out ends the walk instead of going round forever.
func TestRingClosed(t *testing.T) {
	a, b, c := hashOf(1, 0), hashOf(2, 0), hashOf(3, 0)
	for _, tc := range []struct {
		name  string
		edges [][2][dnssecwire.HashSize]byte
		want  bool
	}{
		{"empty", nil, false},
		{"one owner naming itself", [][2][dnssecwire.HashSize]byte{{a, a}}, true},
		{"two owners, one naming itself", [][2][dnssecwire.HashSize]byte{{a, a}, {b, a}}, false},
		{"three in a ring", [][2][dnssecwire.HashSize]byte{{a, b}, {b, c}, {c, a}}, true},
		{"cycle without the first owner", [][2][dnssecwire.HashSize]byte{{a, b}, {b, c}, {c, b}}, false},
		{"next not collected", [][2][dnssecwire.HashSize]byte{{a, b}, {b, hashOf(9, 0)}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan bool, 1)
			go func() { done <- testRing(tc.edges...).closed() }()
			select {
			case got := <-done:
				if got != tc.want {
					t.Errorf("closed() = %v, want %v", got, tc.want)
				}
			case <-time.After(time.Second):
				t.Fatal("closed() did not return")
			}
		})
	}
}

// TestNSEC3Refusal: the parameters a chain is collected with are bounded:
// SHA-1 only, at most MaxNSEC3Iterations and a salt of at most
// MaxNSEC3SaltLen bytes; a collection asked to run with others sends
// nothing.
func TestNSEC3Refusal(t *testing.T) {
	ok := dnssecwire.NSEC3Params{Algorithm: 1, Iterations: MaxNSEC3Iterations, Salt: make([]byte, MaxNSEC3SaltLen)}
	if why := NSEC3Refusal(ok); why != "" {
		t.Errorf("the largest parameters allowed are refused: %s", why)
	}
	for _, tc := range []struct {
		p    dnssecwire.NSEC3Params
		want string
	}{
		{dnssecwire.NSEC3Params{Algorithm: 2}, "algorithm 2"},
		{dnssecwire.NSEC3Params{Algorithm: 1, Iterations: MaxNSEC3Iterations + 1}, "101 extra hash iterations"},
		{dnssecwire.NSEC3Params{Algorithm: 1, Salt: make([]byte, MaxNSEC3SaltLen+1)}, "salt is 33 bytes long"},
		{dnssecwire.NSEC3Params{Algorithm: 1, Salt: make([]byte, 255)}, "salt is 255 bytes long"},
	} {
		if why := NSEC3Refusal(tc.p); !strings.Contains(why, tc.want) {
			t.Errorf("NSEC3Refusal(%+v) = %q, want %q", tc.p, why, tc.want)
		}
		var sent atomic.Int64
		addr := wireNSEC3Server(t, func(int64) []wireNSEC3 { sent.Add(1); return nil })
		c := CollectNSEC3(context.Background(), addr, "example.test", tc.p, CollectOptions{Timeout: time.Second})
		if !strings.Contains(c.Stop, tc.want) || c.Queries != 0 || sent.Load() != 0 {
			t.Errorf("collect with %+v: stop %q after %d queries; want %q before any", tc.p, c.Stop, c.Queries, tc.want)
		}
	}
}

// TestNameSearchStops: the search for a name to ask about looks at the
// context and the deadline as it goes, stops when its hashing budget is
// spent, and ends after one round of gapTries names when less than
// minUncovered of the ring is left unproved, or none of it.
func TestNameSearchStops(t *testing.T) {
	// One record, the ring's last, whose span leaves out only the hashes
	// below its owner: a 2^-40 slice.
	var owner [dnssecwire.HashSize]byte
	owner[5] = 1
	full := testRing([2][dnssecwire.HashSize]byte{owner, hashOf(0, 0)})
	p := dnssecwire.Recommended
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		s    nameSearch
		want string
	}{
		{"canceled", canceled, nameSearch{p: p, blocks: collectBlocks}, context.Canceled.Error()},
		{"deadline passed", context.Background(), nameSearch{p: p, blocks: collectBlocks, deadline: time.Now().Add(-time.Second)}, "the time budget ran out"},
		{"budget spent", context.Background(), nameSearch{p: p, blocks: 10}, "as many random names as one collection may"},
		{"ring all but closed", context.Background(), nameSearch{p: p, blocks: collectBlocks}, "all but closed"},
		{"every hash proved", context.Background(), nameSearch{p: p, blocks: collectBlocks}, "prove every hash empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.s.zone = "example.test"
			before := tc.s.blocks
			r := full
			if tc.want == "prove every hash empty" {
				r = testRing([2][dnssecwire.HashSize]byte{hashOf(0x10, 0), hashOf(0x20, 0)}, [2][dnssecwire.HashSize]byte{hashOf(0x20, 0), hashOf(0x10, 0)})
			}
			name, stop := tc.s.uncovered(tc.ctx, r)
			if name != "" || !strings.Contains(stop, tc.want) {
				t.Fatalf("uncovered = %q, %q; want stop %q", name, stop, tc.want)
			}
			if (tc.want == "all but closed" || tc.want == "prove every hash empty") && before-tc.s.blocks != gapTries*dnssecwire.HashBlocks("abcdefghijkl.example.test", p) {
				t.Errorf("spent %d blocks on %d tries", before-tc.s.blocks, gapTries)
			}
		})
	}
	// An empty ring covers nothing: the first name tried is asked about.
	s := nameSearch{zone: "example.test", p: p, blocks: collectBlocks}
	if name, stop := s.uncovered(context.Background(), testRing()); stop != "" || !strings.HasSuffix(name, ".example.test") {
		t.Errorf("empty ring: %q, %q", name, stop)
	}
	// A real span smaller than one round's tries can find, 1/2048 of the
	// ring, is searched on rather than given up.
	small := testRing([2][dnssecwire.HashSize]byte{hashOf(0x80, 0x20), hashOf(0x80, 0)})
	for range 5 {
		s := nameSearch{zone: "example.test", p: p, blocks: collectBlocks}
		if name, stop := s.uncovered(context.Background(), small); stop != "" || small.covered(dnssecwire.Hash(name, p)) {
			t.Fatalf("1/2048 left: %q, %q", name, stop)
		}
	}
}

// TestRingUncoveredShare checks the share of the hash space a ring leaves
// unproved.
func TestRingUncoveredShare(t *testing.T) {
	type edge = [2][dnssecwire.HashSize]byte
	for _, tc := range []struct {
		name  string
		edges []edge
		want  float64
	}{
		{"empty", nil, 1},
		{"one record up to the middle", []edge{{hashOf(0, 0), hashOf(0x80, 0)}}, 0.5},
		{"one record wrapping round", []edge{{hashOf(0x80, 0x20), hashOf(0x80, 0)}}, 1.0 / 2048},
		{"closed ring", []edge{{hashOf(0x10, 0), hashOf(0x20, 0)}, {hashOf(0x20, 0), hashOf(0x10, 0)}}, 0},
		{"two short spans", []edge{{hashOf(0x00, 0), hashOf(0x40, 0)}, {hashOf(0x80, 0), hashOf(0xc0, 0)}}, 0.5},
		// covered asks only the owner just before a hash, as here.
		{"span past the next owner", []edge{{hashOf(0x00, 0), hashOf(0xc0, 0)}, {hashOf(0x40, 0), hashOf(0x50, 0)}}, 0.6875},
	} {
		got := testRing(tc.edges...).uncoveredShare()
		if diff := got - tc.want; diff > 1e-12 || diff < -1e-12 {
			t.Errorf("%s: %g, want %g", tc.name, got, tc.want)
		}
	}
}

// TestCollectNSEC3EndsWhenAllButClosed: a server whose one record leaves
// only a sliver of the ring unproved ends the collection after one query,
// at the most iterations and the longest salt allowed, instead of hashing
// tens of thousands of names before each further query.
func TestCollectNSEC3EndsWhenAllButClosed(t *testing.T) {
	p := dnssecwire.NSEC3Params{Algorithm: 1, Iterations: MaxNSEC3Iterations, Salt: make([]byte, MaxNSEC3SaltLen)}
	var n atomic.Int64
	addr := wireNSEC3Server(t, func(int64) []wireNSEC3 {
		// owner 00 00 00 00 01 00.. + k, next ff..ff: all but the hashes
		// below the owner, a 2^-32 slice, are proved empty.
		owner := hashOf(0, 0)
		owner[4] = 1
		owner[dnssecwire.HashSize-1] = byte(n.Add(1))
		var next [dnssecwire.HashSize]byte
		for i := range next {
			next[i] = 0xff
		}
		return []wireNSEC3{{owner: owner, next: next, params: p}}
	})
	c := CollectNSEC3(context.Background(), addr, "example.test", p, CollectOptions{Timeout: 2 * time.Second, MaxQueries: 6})
	if c.Complete || !strings.Contains(c.Stop, "all but closed") || c.Queries != 1 {
		t.Fatalf("complete %v, stop %q after %d queries; want the ring all but closed after 1", c.Complete, c.Stop, c.Queries)
	}
}

// TestCollectNSEC3StopGuards: the guards that end a collection whose
// answers will not close the ring.
func TestCollectNSEC3StopGuards(t *testing.T) {
	p := dnssecwire.Recommended
	t.Run("cycle without the first owner", func(t *testing.T) {
		a, b, c := hashOf(0x10, 0), hashOf(0x20, 0), hashOf(0x30, 0)
		addr := wireNSEC3Server(t, func(int64) []wireNSEC3 {
			return []wireNSEC3{{owner: a, next: b, params: p}, {owner: b, next: c, params: p}, {owner: c, next: b, params: p}}
		})
		done := make(chan NSEC3Chain, 1)
		go func() {
			done <- CollectNSEC3(context.Background(), addr, "example.test", p, CollectOptions{Timeout: 2 * time.Second, MaxQueries: 50})
		}()
		select {
		case ch := <-done:
			if ch.Complete || ch.Stop == "" || ch.Queries > uselessLimit+1 || len(ch.Hashes) != 3 {
				t.Errorf("complete %v, stop %q, %d queries, %d hashes", ch.Complete, ch.Stop, ch.Queries, len(ch.Hashes))
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the collection did not end")
		}
	})
	t.Run("the same record every time", func(t *testing.T) {
		rec := wireNSEC3{owner: hashOf(0x10, 0), next: hashOf(0x10, 1), params: p}
		addr := wireNSEC3Server(t, func(int64) []wireNSEC3 { return []wireNSEC3{rec} })
		c := CollectNSEC3(context.Background(), addr, "example.test", p, CollectOptions{Timeout: 2 * time.Second, MaxQueries: 100})
		if c.Complete || !strings.Contains(c.Stop, "added no NSEC3 record") || c.Queries != uselessLimit+1 {
			t.Errorf("stop %q after %d queries; want no record added after %d", c.Stop, c.Queries, uselessLimit+1)
		}
	})
	t.Run("hash cap", func(t *testing.T) {
		var k atomic.Int64
		addr := wireNSEC3Server(t, func(int64) []wireNSEC3 {
			var out []wireNSEC3
			for range maxNSEC3PerAnswer {
				i := byte(k.Add(1))
				out = append(out, wireNSEC3{owner: hashOf(i, 0), next: hashOf(i, 1), params: p})
			}
			return out
		})
		c := CollectNSEC3(context.Background(), addr, "example.test", p, CollectOptions{Timeout: 2 * time.Second, MaxQueries: 100, maxHashes: 5})
		if !strings.Contains(c.Stop, "holds 5 hashes") || c.Queries != 2 || len(c.Hashes) != 6 {
			t.Errorf("stop %q after %d queries with %d hashes; want the cap after 2 with 6", c.Stop, c.Queries, len(c.Hashes))
		}
	})
	t.Run("records with other parameters are not kept", func(t *testing.T) {
		var (
			k      atomic.Int64
			mu     sync.Mutex
			others [][dnssecwire.HashSize]byte
		)
		addr := wireNSEC3Server(t, func(int64) []wireNSEC3 {
			i := byte(k.Add(1))
			salted := wireNSEC3{owner: hashOf(i, 2), next: hashOf(i, 3), params: dnssecwire.NSEC3Params{Algorithm: 1, Salt: []byte{0xaa}}}
			more := wireNSEC3{owner: hashOf(i, 4), next: hashOf(i, 5), params: dnssecwire.NSEC3Params{Algorithm: 1, Iterations: 5}}
			mu.Lock()
			others = append(others, salted.owner, more.owner)
			mu.Unlock()
			return []wireNSEC3{{owner: hashOf(i, 0), next: hashOf(i, 1), params: p}, salted, more}
		})
		c := CollectNSEC3(context.Background(), addr, "example.test", p, CollectOptions{Timeout: 2 * time.Second, MaxQueries: 4})
		if len(c.Hashes) != 4 {
			t.Errorf("kept %d hashes from 4 answers, want 4", len(c.Hashes))
		}
		mu.Lock()
		defer mu.Unlock()
		for _, h := range others {
			if c.Has(h) {
				t.Errorf("kept %x, a record hashed with other parameters", h[:2])
			}
		}
	})
}

// TestReadNSEC3RecordsErrors: answers that cannot be read, or that report
// a failure, give an error and no records.
func TestReadNSEC3RecordsErrors(t *testing.T) {
	good := nsec3Answer(t, 7, dnsmessage.RCodeNameError, "example.test", []wireNSEC3{{owner: hashOf(1, 0), next: hashOf(2, 0), params: dnssecwire.Recommended}})
	if recs, err := readNSEC3Records(good, 7, "example.test"); err != nil || len(recs) != 1 {
		t.Fatalf("good answer: %v, %v", recs, err)
	}
	for _, tc := range []struct {
		name string
		msg  []byte
		id   uint16
		want string
	}{
		{"other ID", good, 8, "unexpected message"},
		{"server failure", nsec3Answer(t, 7, dnsmessage.RCodeServerFailure, "example.test", nil), 7, "the server answered"},
		{"cut in the authority section", good[:len(good)-5], 7, ""},
		{"cut in the header", good[:5], 7, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recs, err := readNSEC3Records(tc.msg, tc.id, "example.test")
			if err == nil || len(recs) != 0 || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("readNSEC3Records = %v, %v; want an error %q", recs, err, tc.want)
			}
		})
	}
}

// TestReadNSEC3RecordsKeepsChainRecords: an answer gives at most
// maxNSEC3PerAnswer records, and only those whose owner is a hash directly
// under the zone.
func TestReadNSEC3RecordsKeepsChainRecords(t *testing.T) {
	var recs []wireNSEC3
	for i := range 5 {
		recs = append(recs, wireNSEC3{owner: hashOf(byte(i+1), 0), next: hashOf(byte(i+1), 1), params: dnssecwire.Recommended})
	}
	got, err := readNSEC3Records(nsec3Answer(t, 1, dnsmessage.RCodeNameError, "example.test", recs), 1, "example.test")
	if err != nil || len(got) != maxNSEC3PerAnswer {
		t.Fatalf("got %d records, %v; want %d", len(got), err, maxNSEC3PerAnswer)
	}
	// Owners a label deeper, or in another zone, are not the chain's.
	for _, zone := range []string{"sub.example.test", "other.test"} {
		got, err = readNSEC3Records(nsec3Answer(t, 1, dnsmessage.RCodeNameError, zone, recs[:1]), 1, "example.test")
		if err != nil || len(got) != 0 {
			t.Errorf("owner under %s: %d records, %v", zone, len(got), err)
		}
	}
}

// wireNSEC3 is one NSEC3 record a test server sends, with any parameters.
type wireNSEC3 struct {
	owner, next [dnssecwire.HashSize]byte
	params      dnssecwire.NSEC3Params
}

var testBase32Hex = base32.HexEncoding.WithPadding(base32.NoPadding)

// nsec3Answer is a reply with id and rcode whose authority section holds
// recs, owned under zone.
func nsec3Answer(t testing.TB, id uint16, rcode dnsmessage.RCode, zone string, recs []wireNSEC3) []byte {
	t.Helper()
	msg, err := buildNSEC3Answer(id, rcode, zone, recs)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// buildNSEC3Answer is nsec3Answer without a test to fail.
func buildNSEC3Answer(id uint16, rcode dnsmessage.RCode, zone string, recs []wireNSEC3) ([]byte, error) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: true, Authoritative: true, RCode: rcode})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("x." + zone + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	_ = b.StartAuthorities()
	for _, r := range recs {
		data := append(r.params.Append(nil), dnssecwire.HashSize)
		data = append(data, r.next[:]...)
		name := dnsmessage.MustNewName(strings.ToLower(testBase32Hex.EncodeToString(r.owner[:])) + "." + zone + ".")
		h := dnsmessage.ResourceHeader{Name: name, Type: typeNSEC3, Class: dnsmessage.ClassINET, TTL: 60}
		if err := b.UnknownResource(h, dnsmessage.UnknownResource{Type: typeNSEC3, Data: data}); err != nil {
			return nil, err
		}
	}
	return b.Finish()
}

// wireNSEC3Server is a UDP server on localhost that answers the n-th query
// for a name under example.test with NXDOMAIN and the records answer
// gives.
func wireNSEC3Server(t *testing.T, answer func(n int64) []wireNSEC3) string {
	t.Helper()
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var n atomic.Int64
	go func() {
		buf := make([]byte, 1500)
		for {
			size, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:size])
			if err != nil {
				continue
			}
			msg, err := buildNSEC3Answer(h.ID, dnsmessage.RCodeNameError, "example.test", answer(n.Add(1)))
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(msg, addr)
		}
	}()
	return pc.LocalAddr().String()
}
