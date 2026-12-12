package dns

import (
	"context"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/dnstest"
)

func TestParseResolverList(t *testing.T) {
	got, err := ParseResolverList([]string{"# public", "1.1.1.1", " 8.8.8.8:5353 ", "", "1.1.1.1:53", "2001:db8::1"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"1.1.1.1:53", "8.8.8.8:5353", "[2001:db8::1]:53"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if _, err := ParseResolverList([]string{"resolver.example.com"}); err == nil {
		t.Fatal("hostname accepted; resolvers must be IP addresses")
	}
}

// TestParseResolverListEncrypted covers #404: DoT and DoH entries are taken
// as -dns-server takes them, a DoT entry's default port is made explicit so
// it dedupes, and a bad entry's error never shows a DoH credential.
func TestParseResolverListEncrypted(t *testing.T) {
	got, err := ParseResolverList([]string{"1.1.1.1", "tls://dns.example", "tls://dns.example:853", "https://dns.example/dns-query", "tls://[2001:db8::1]"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"1.1.1.1:53", "tls://dns.example:853", "https://dns.example/dns-query", "tls://[2001:db8::1]:853"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	// A comma list is not one pool member (#596), whatever its transport.
	for _, bad := range []string{"tls://", "tls://dns.example:99999", "ftp://dns.example", "https://user:s3cret@/path",
		"tls://dns.example,tls://dns2.example", "https://a.example/q,https://b.example/q", "1.1.1.1,9.9.9.9"} {
		_, err := ParseResolverList([]string{bad})
		if err == nil {
			t.Errorf("%q accepted", bad)
		} else if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%q: error shows the credential: %v", bad, err)
		}
	}
	p := NewPool([]string{"https://user:s3cret@dns.example/q/t0ken"}, time.Second)
	if st := p.Stats()[0]; st.Addr != "https://dns.example/…" {
		t.Errorf("pool member shown as %q, want it without credentials", st.Addr)
	}
}

func TestParseResolverListRejectsBadPorts(t *testing.T) {
	for _, line := range []string{"9.9.9.9:abc", "9.9.9.9:99999", "9.9.9.9:0", "9.9.9.9:-1"} {
		_, err := ParseResolverList([]string{"1.1.1.1", line})
		if err == nil {
			t.Fatalf("%q accepted; want a port error", line)
		}
		if !strings.Contains(err.Error(), line) {
			t.Fatalf("%q: error does not name the offending line: %v", line, err)
		}
		if !strings.Contains(err.Error(), "1-65535") {
			t.Fatalf("%q: error does not state the port range: %v", line, err)
		}
	}
}

func TestPoolRotatesAndBenches(t *testing.T) {
	p := NewPool([]string{"192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53"}, time.Second)
	now := time.Unix(0, 0)
	p.now = func() time.Time { return now }

	seen := map[string]int{}
	for i := 0; i < 6; i++ {
		seen[p.pick(nil).Addr]++
	}
	for _, m := range p.members {
		if seen[m.Addr] != 2 {
			t.Fatalf("round-robin uneven: %v", seen)
		}
	}
	if m := p.pick(p.members[0]); m == p.members[0] {
		t.Fatal("pick returned the resolver it was asked to avoid")
	}

	// The first resolver fails every lookup and is benched after the window.
	bad := p.members[0]
	for i := 0; i < poolHealthMinLookups; i++ {
		p.report(bad, OutcomeTimeout)
	}
	if st := p.Stats()[0]; st.Benched != 1 || st.Failed != poolHealthMinLookups {
		t.Fatalf("stats after failures = %+v", st)
	}
	for i := 0; i < 10; i++ {
		if p.pick(nil) == bad {
			t.Fatal("benched resolver picked while others are healthy")
		}
	}
	// Once the bench expires it is back in rotation.
	now = now.Add(poolBenchFor + time.Second)
	back := false
	for i := 0; i < 3; i++ {
		back = back || p.pick(nil) == bad
	}
	if !back {
		t.Fatal("resolver never returned after its bench")
	}
}

// TestQueriesFor checks that the pool books the queries a lookup really
// sends: default types are two, and CNAME is one, its own query (#236, #249).
func TestQueriesFor(t *testing.T) {
	for _, tc := range []struct {
		types []string
		want  int
	}{
		{nil, 2},
		{[]string{"A"}, 1},
		{[]string{"A", "AAAA"}, 2},
		{[]string{"A", "AAAA", "CNAME"}, 3},
		{[]string{"NS", "MX", "TXT"}, 3},
	} {
		if got := QueriesFor(tc.types); got != tc.want {
			t.Errorf("QueriesFor(%v) = %d, want %d", tc.types, got, tc.want)
		}
	}
}

// TestResolveTypesAtOnce covers #250: a name's record types are looked up
// at the same time, so two slow types cost one delay, not two, and the
// records still come back in the order of types.
//
// The server answers neither query until both have arrived, so lookups made
// one after another never get an answer in time; nothing is measured against
// the clock (#511).
func TestResolveTypesAtOnce(t *testing.T) {
	var arrived atomic.Int64
	var alone atomic.Bool
	both := make(chan struct{})
	srv := dnstest.Start(t, func(dnstest.Query) dnstest.Reply {
		if arrived.Add(1) == 2 {
			close(both)
		}
		select {
		case <-both:
		case <-time.After(5 * time.Second):
			alone.Store(true) // the other type was not asked while this one waited
		}
		return dnstest.Reply{A: []string{"192.0.2.10"}, AAAA: []string{"2001:db8::10"}}
	})
	l := Lookup{Resolver: NewResolver(30*time.Second, srv.Addr), Timeout: 30 * time.Second, Types: []string{"A", "AAAA"}}
	recs, _, err := l.ResolveTypes(context.Background(), "www.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 || recs[0].Type != "A" || recs[1].Type != "AAAA" {
		t.Errorf("records = %v, want A then AAAA", recs)
	}
	if alone.Load() {
		t.Error("a lookup waited for the other type in vain: they were made one after another")
	}
}

// TestTypesArePriced: every type -type accepts has a query cost, and no
// cost is listed for a type it rejects (#264).
func TestTypesArePriced(t *testing.T) {
	if len(queriesPerType) != len(Types()) {
		t.Errorf("queriesPerType prices %d types, Types lists %d", len(queriesPerType), len(Types()))
	}
	for _, typ := range Types() {
		if queriesPerType[typ] < 1 {
			t.Errorf("type %s has no query cost", typ)
		}
		if _, err := ParseTypes(typ); err != nil {
			t.Errorf("ParseTypes(%s): %v", typ, err)
		}
	}
}

// TestPoolReservesWireQueries resolves through a capped member on a fake
// clock and checks the slots Resolve books (#236): one per wire query the
// lookup sends, not one per record type, so default types book two and a
// CNAME lookup one (#249).
func TestPoolReservesWireQueries(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{"www.example.com": {A: "192.0.2.10", AAAA: "2001:db8::10"}})
	for _, tc := range []struct {
		types []string
		want  int // slots booked by one lookup
	}{
		{nil, 2},
		{[]string{"A", "AAAA", "CNAME"}, 3},
	} {
		p := NewPool([]string{srv.addr}, 2*time.Second)
		p.SetRatePerResolver(10) // 100ms per query
		now := time.Unix(0, 0)
		p.now = func() time.Time { return now }
		p.sleep = func(context.Context, time.Duration) error { return nil }
		m := p.members[0]
		m.trusted = true // no canary or second opinion: only the lookup books
		ans := p.Resolve(context.Background(), Lookup{Timeout: 2 * time.Second, Types: tc.types}, "www.example.com")
		if ans.Outcome != OutcomeFound {
			t.Fatalf("types %v: outcome %v, want found", tc.types, ans.Outcome)
		}
		if want := now.Add(time.Duration(tc.want) * 100 * time.Millisecond); !m.free.Equal(want) {
			t.Errorf("types %v: member free at %v, want %v (%d slots)", tc.types, m.free.Sub(now), want.Sub(now), tc.want)
		}
	}
}

// TestPoolProbeRunsMembersConcurrently covers #399: stalled members are
// probed side by side, so a probe costs about one timeout rather than one
// per dead member, and the results stay in pool order.
func TestPoolProbeRunsMembersConcurrently(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{"example.com": {A: "192.0.2.10"}})
	const dead = 6
	addrs := make([]string, 0, dead+1)
	for range dead {
		addrs = append(addrs, startBlackHole(t))
	}
	addrs = append(addrs, srv.addr)
	timeout := time.Second
	p := NewPool(addrs, timeout)
	defer p.CloseIdleConnections()

	start := time.Now()
	got := p.Probe(context.Background(), Lookup{Timeout: timeout, Attempts: 1, Types: []string{"A"}}, "example.com", len(addrs))
	// Serially the dead members alone would take dead*timeout (6s).
	if elapsed := time.Since(start); elapsed > dead*timeout/2 {
		t.Fatalf("probe took %v; members were not probed concurrently", elapsed)
	}
	if len(got) != len(addrs) {
		t.Fatalf("got %d results, want %d", len(got), len(addrs))
	}
	for i, r := range got {
		want := OutcomeTimeout
		if i == dead {
			want = OutcomeFound
		}
		if r.Addr != addrs[i] || r.Outcome != want {
			t.Errorf("result %d = %s %v, want %s %v", i, r.Addr, r.Outcome, addrs[i], want)
		}
	}

	// One worker still probes every member, in order.
	one := NewPool([]string{srv.addr, srv.addr}, timeout)
	defer one.CloseIdleConnections()
	for i, r := range one.Probe(context.Background(), Lookup{Timeout: timeout, Attempts: 1, Types: []string{"A"}}, "example.com", 0) {
		if r.Outcome != OutcomeFound {
			t.Errorf("single-worker result %d = %v, want found", i, r.Outcome)
		}
	}
}

// TestPoolRatePerResolver drives the per-resolver cap (#196) on a fake clock:
// lookups go to members with room first, wait for the one that frees up
// soonest when every cap is spent, and count each spent cap as throttled.
func TestPoolRatePerResolver(t *testing.T) {
	p := NewPool([]string{"192.0.2.1:53", "192.0.2.2:53"}, time.Second)
	p.SetRatePerResolver(2) // one query per 500ms per member
	now := time.Unix(0, 0)
	p.now = func() time.Time { return now }
	var waits []time.Duration
	p.sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	a, b := p.members[0], p.members[1]
	ms := 500 * time.Millisecond

	lookup := func(want *PoolResolver, wantWait time.Duration) {
		t.Helper()
		m := p.pick(nil)
		if m != want {
			t.Fatalf("pick = %s, want %s", m.Addr, want.Addr)
		}
		waits = nil
		if err := p.reserve(context.Background(), m, 1); err != nil {
			t.Fatal(err)
		}
		if len(waits) != 1 || waits[0] != wantWait {
			t.Fatalf("%s waited %v, want %v", m.Addr, waits, wantWait)
		}
	}
	lookup(a, 0)
	lookup(b, 0)
	// Both caps are spent: wait for a, whose slot frees first, then b.
	lookup(a, ms)
	lookup(b, ms)
	lookup(a, 2*ms)
	if st := p.Stats(); st[0].Throttled != 3 || st[1].Throttled != 3 {
		t.Fatalf("throttled = %d, %d, want 3, 3", st[0].Throttled, st[1].Throttled)
	}

	// Once the clock passes b's slots it has room again and is preferred
	// over a, which is still booked ahead.
	now = now.Add(2 * ms)
	lookup(b, 0)
	if st := p.Stats(); st[0].Throttled != 4 || st[1].Throttled != 3 {
		t.Fatalf("throttled = %d, %d, want 4, 3", st[0].Throttled, st[1].Throttled)
	}

	// A lookup of several record types books one slot per query.
	now = now.Add(time.Minute)
	if err := p.reserve(context.Background(), a, 3); err != nil {
		t.Fatal(err)
	}
	if !a.free.Equal(now.Add(3 * ms)) {
		t.Fatalf("after a 3-query lookup a is free at %v, want %v", a.free, now.Add(3*ms))
	}

	// A second opinion waits for a capped member rather than going without.
	if got := p.pickHealthy(b); got != a {
		t.Fatalf("pickHealthy(b) with a capped = %v, want a", got)
	}

	// Uncapped, nothing waits or is throttled.
	p.SetRatePerResolver(0)
	waits = nil
	if p.pick(nil) == nil || p.reserve(context.Background(), a, 1) != nil || len(waits) != 0 {
		t.Fatalf("uncapped pool waited: %v", waits)
	}
}

func TestPoolPickPrefersAvoidedHealthyOverBenched(t *testing.T) {
	p := NewPool([]string{"192.0.2.1:53", "192.0.2.2:53"}, time.Second)
	now := time.Unix(0, 0)
	p.now = func() time.Time { return now }
	healthy, benched := p.members[0], p.members[1]
	benched.until = now.Add(30 * time.Second)

	for i := 0; i < 4; i++ {
		if got := p.pick(healthy); got != healthy {
			t.Fatalf("pick(healthy) = %s, want the healthy avoided member over the benched one", got.Addr)
		}
	}
	// With every member benched, the one whose bench ends soonest is used.
	healthy.until = now.Add(time.Minute)
	if got := p.pick(healthy); got != benched {
		t.Fatalf("all benched: pick = %s, want the soonest-unbenched member", got.Addr)
	}
}

// TestPoolBenchesDeadMemberFast covers #463: a member that fails a few
// lookups in a row is benched without waiting for a window of 20, each
// repeat bench lasts twice the one before up to a cap, and a member that
// answers again starts over at the shortest bench.
func TestPoolBenchesDeadMemberFast(t *testing.T) {
	p := NewPool([]string{"192.0.2.1:53", "192.0.2.2:53"}, time.Second)
	now := time.Unix(0, 0)
	p.now = func() time.Time { return now }
	dead := p.members[0]
	benchedFor := func() time.Duration {
		dead.mu.Lock()
		defer dead.mu.Unlock()
		return dead.until.Sub(now)
	}
	failStreak := func() {
		for range poolBenchStreak {
			p.report(dead, OutcomeTimeout)
		}
	}

	failStreak()
	if st := p.Stats()[0]; st.Benched != 1 || benchedFor() != poolBenchFor {
		t.Fatalf("after %d timeouts: benched %d for %v, want once for %v", poolBenchStreak, st.Benched, benchedFor(), poolBenchFor)
	}
	// Lookups still in flight when it was benched do not bench it again.
	p.report(dead, OutcomeTimeout)
	if st := p.Stats()[0]; st.Benched != 1 {
		t.Fatalf("a late failure re-benched it: %d benches", st.Benched)
	}

	want := poolBenchFor
	for range 5 {
		now = now.Add(benchedFor() + time.Second)
		failStreak()
		want = min(2*want, poolBenchMax)
		if got := benchedFor(); got != want {
			t.Fatalf("repeat bench lasts %v, want %v", got, want)
		}
	}
	if st := p.Stats()[0]; st.Benched != 6 {
		t.Errorf("benched %d times, want 6", st.Benched)
	}

	// An answer resets the backoff.
	now = now.Add(benchedFor() + time.Second)
	p.report(dead, OutcomeNXDomain)
	failStreak()
	if got := benchedFor(); got != poolBenchFor {
		t.Errorf("bench after an answer lasts %v, want %v again", got, poolBenchFor)
	}

	// Failures that are not in a row still bench through the window.
	other := p.members[1]
	for i := range poolHealthMinLookups {
		o := OutcomeTimeout
		if i%3 == 2 {
			o = OutcomeFound
		}
		p.report(other, o)
	}
	if st := p.Stats()[1]; st.Benched != 1 {
		t.Errorf("a member failing two lookups in three: benched %d times, want 1 by the window", st.Benched)
	}
}

// TestPoolFailedCanaryCounts covers #463: a member that never answers its
// canary checks is benched by them, since each one fails like a lookup.
func TestPoolFailedCanaryCounts(t *testing.T) {
	srv := dnstest.Start(t, func(dnstest.Query) dnstest.Reply { return dnstest.Dropped })
	p := NewPool([]string{srv.Addr}, 50*time.Millisecond)
	p.AddCanary("www.example.com")
	l := Lookup{Timeout: 50 * time.Millisecond, Types: []string{"A"}}
	m := p.members[0]
	for range poolBenchStreak {
		p.checkCanary(context.Background(), m, l)
	}
	if st := p.Stats()[0]; st.Benched != 1 || st.Failed != poolBenchStreak {
		t.Errorf("after %d failed canaries: benched %d, failed %d; want 1 and %d", poolBenchStreak, st.Benched, st.Failed, poolBenchStreak)
	}
}
