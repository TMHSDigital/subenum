package dns

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/dnstest"
)

// trustedDNS answers every A query with ip (or refuses it) and counts them.
func trustedDNS(t *testing.T, ip string, refuse bool) (string, *atomic.Int64) {
	t.Helper()
	var n atomic.Int64
	s := dnstest.Start(t, func(dnstest.Query) dnstest.Reply {
		n.Add(1)
		if refuse {
			return dnstest.Refused
		}
		return dnstest.Reply{A: []string{ip}}
	})
	return s.Addr, &n
}

// A -dns-server list spreads the trusted lookups across its servers (#531).
func TestTrustedListSpreadsLookups(t *testing.T) {
	a, na := trustedDNS(t, "192.0.2.1", false)
	b, nb := trustedDNS(t, "192.0.2.2", false)
	r := NewResolver(time.Second, a+","+b)
	for range 10 {
		if _, err := r.LookupIP(context.Background(), "ip4", "www.example.test."); err != nil {
			t.Fatalf("lookup: %v", err)
		}
	}
	if na.Load() == 0 || nb.Load() == 0 {
		t.Fatalf("queries: first server %d, second %d; want both used", na.Load(), nb.Load())
	}
}

// A server that keeps refusing is benched: the others carry the lookups,
// and every lookup still gets its answer (#531).
func TestTrustedListBenchesRefusingServer(t *testing.T) {
	bad, nbad := trustedDNS(t, "", true)
	good, ngood := trustedDNS(t, "192.0.2.2", false)
	r := NewResolver(time.Second, bad+","+good)
	lookup := func() {
		t.Helper()
		ips, err := r.LookupIP(context.Background(), "ip4", "www.example.test.")
		if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.2" {
			t.Fatalf("lookup = %v, %v; want the answering server's 192.0.2.2", ips, err)
		}
	}
	for range 10 {
		lookup()
	}
	before := nbad.Load()
	for range 20 {
		lookup()
	}
	if got := nbad.Load(); got != before {
		t.Fatalf("the refusing server got %d more queries while benched", got-before)
	}
	if ngood.Load() < 20 {
		t.Fatalf("the answering server got %d queries, want at least 20", ngood.Load())
	}
}

// A scan lookup (which carries a wire budget) whose turn lands on a list
// member that refuses or answers SERVFAIL is asked again of another member,
// so every name still gets its answer, and the failing member is benched
// after benchAfter of them (#566).
func TestTrustedListFailsOverInScan(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply dnstest.Reply
	}{{"refused", dnstest.Refused}, {"servfail", dnstest.ServFail}} {
		t.Run(tc.name, func(t *testing.T) {
			var nbad atomic.Int64
			bad := dnstest.Start(t, func(dnstest.Query) dnstest.Reply {
				nbad.Add(1)
				return tc.reply
			}).Addr
			good, _ := trustedDNS(t, "192.0.2.2", false)
			l := Lookup{Resolver: NewResolver(time.Second, bad+","+good), Timeout: time.Second, Types: []string{"A"}}
			for i := range 20 {
				recs, _, err := l.ResolveTypes(context.Background(), "www.example.test")
				if err != nil || len(recs) != 1 || recs[0].Value != "192.0.2.2" {
					t.Fatalf("lookup %d = %v, %v; want the answering member's 192.0.2.2", i, recs, err)
				}
			}
			if got := nbad.Load(); got != benchAfter {
				t.Errorf("the failing member got %d queries, want %d before it is benched", got, benchAfter)
			}
		})
	}
}

// With every server benched the list still dials them in turn, so a run
// whose resolvers all throttle for a while is slowed, not stopped.
func TestMultiDialerPicksWhenAllBenched(t *testing.T) {
	m := newMultiDialer(time.Second, []string{"127.0.0.1:1", "127.0.0.1:2"}, nil)
	for _, h := range m.health {
		for range benchAfter {
			h.fail()
		}
	}
	seen := map[int]bool{}
	for range 4 {
		seen[m.pick()] = true
	}
	if len(seen) != 2 {
		t.Fatalf("picked %v with all benched; want both in turn", seen)
	}
}

func TestDisplayServerList(t *testing.T) {
	got := DisplayServer("https://a.example/dns-query?token=x,https://b.example/dns-query")
	if want := "https://a.example/…,https://b.example/…"; got != want {
		t.Fatalf("DisplayServer = %q, want %q", got, want)
	}
	if got := Transport("tls://a.example,tls://b.example"); got != TransportTLS {
		t.Fatalf("Transport = %q, want %q", got, TransportTLS)
	}
}

// A DoH server in a list that answers HTTP 429 is benched like a UDP one
// that refuses: DoH's exchange fails inside Write, which counts too (#553).
func TestTrustedListBenchesThrottlingDoH(t *testing.T) {
	var throttled atomic.Int64
	bad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		throttled.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer bad.Close()
	answer := func(dnstest.Query) dnstest.Reply { return dnstest.Reply{A: []string{"192.0.2.2"}} }
	srv := dnstest.Start(t, answer)
	good := httptest.NewTLSServer(srv.DoHHandler(answer))
	defer good.Close()
	trustOnly(t, good) // httptest servers share one certificate
	r := NewResolver(2*time.Second, bad.URL+"/dns-query,"+good.URL+"/dns-query")
	lookup := func() {
		t.Helper()
		if ips, err := r.LookupIP(context.Background(), "ip4", "www.example.test."); err != nil || len(ips) != 1 {
			t.Fatalf("lookup = %v, %v; want the answering server's address", ips, err)
		}
	}
	for range 10 {
		lookup()
	}
	before := throttled.Load()
	for range 20 {
		lookup()
	}
	if got := throttled.Load(); got != before {
		t.Fatalf("the throttling server got %d more requests while benched", got-before)
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// TestServerHealthRecord covers #556: what one read says about a server,
// and how long failures bench it.
func TestServerHealthRecord(t *testing.T) {
	header := func(rcode byte) []byte { return []byte{0, 1, 0x81, rcode} }
	for _, tc := range []struct {
		name  string
		msg   []byte
		err   error
		fails int
	}{
		{"timeout", nil, timeoutErr{}, 1},
		{"connection error", nil, errors.New("connection reset"), 1},
		{"refused", header(rcodeRefused), nil, 1},
		{"servfail", header(rcodeServFail), nil, 1},
		{"nxdomain", header(3), nil, 0},
		{"canceled lookup", nil, context.Canceled, 0},
		{"end of stream", nil, io.EOF, 0},
		{"short read", []byte{0, 1}, nil, 0},
	} {
		h := &serverHealth{}
		h.noteRead(tc.msg, tc.err)
		if h.fails != tc.fails {
			t.Errorf("%s: fails %d, want %d", tc.name, h.fails, tc.fails)
		}
	}
	h := &serverHealth{}
	h.noteRead(nil, timeoutErr{})
	h.noteRead(header(0), nil)
	if h.fails != 0 {
		t.Errorf("an answer left fails at %d, want 0", h.fails)
	}
	for range benchAfter {
		h.noteRead(header(rcodeRefused), nil)
	}
	now := time.Now()
	if !h.benched(now) || h.benched(now.Add(benchFor+time.Second)) {
		t.Errorf("after %d refusals: benched now %v, after benchFor %v; want true, false", benchAfter, h.benched(now), h.benched(now.Add(benchFor+time.Second)))
	}
}

// pieces serves its chunks one per Read.
type pieces struct {
	net.Conn
	chunks [][]byte
}

func (p *pieces) Read(b []byte) (int, error) {
	if len(p.chunks) == 0 {
		return 0, io.EOF
	}
	n := copy(b, p.chunks[0])
	p.chunks = p.chunks[1:]
	return n, nil
}

// TestHealthConnReadsTheRCodeOnce covers #556: a stream reply that arrives
// in pieces is recorded once, from its header, and later reads change
// nothing.
func TestHealthConnReadsTheRCodeOnce(t *testing.T) {
	h := &serverHealth{fails: 1}
	reply := []byte{0, 12, 0, 1, 0x81, rcodeRefused, 0, 0, 0, 0, 0, 0, 0, 0}
	c := &healthConn{Conn: &pieces{chunks: [][]byte{reply[:1], reply[1:3], reply[3:], {0, 12, 0, 1, 0x81, 0}}}, h: h}
	buf := make([]byte, 64)
	for range 4 {
		_, _ = c.Read(buf)
	}
	if h.fails != 2 {
		t.Errorf("fails %d, want 2: the one refusal recorded once, the later reply ignored", h.fails)
	}
}

// TestHealthConnCountsAHangUp covers #604: a stream server that closes the
// connection before any reply header has failed that lookup, and a member
// that keeps doing it is benched.
func TestHealthConnCountsAHangUp(t *testing.T) {
	h := &serverHealth{}
	for range benchAfter {
		c := &healthConn{Conn: &pieces{}, h: h}
		if _, err := c.Read(make([]byte, 64)); !errors.Is(err, io.EOF) {
			t.Fatalf("Read error = %v, want io.EOF", err)
		}
	}
	if !h.benched(time.Now()) {
		t.Errorf("after %d hang-ups: fails %d, want the member benched", benchAfter, h.fails)
	}
	// After a whole header, the end of the stream says nothing more.
	h = &serverHealth{}
	c := &healthConn{Conn: &pieces{chunks: [][]byte{{0, 12, 0, 1, 0x81, 0}}}, h: h}
	buf := make([]byte, 64)
	_, _ = c.Read(buf)
	_, _ = c.Read(buf)
	if h.fails != 0 {
		t.Errorf("an answer then the end of the stream: fails %d, want 0", h.fails)
	}
}

// TestMultiDialerBenchesFailedDials covers #556: a member that cannot be
// reached is benched after benchAfter failed dials, and a dial abandoned
// with its lookup counts for nothing.
func TestMultiDialerBenchesFailedDials(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	_ = ln.Close()
	// A DoT member that cannot be connected to, and one that never answers
	// the TLS handshake.
	silent, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	go func() {
		var held []net.Conn // accepted, never answered
		defer func() {
			for _, c := range held {
				_ = c.Close()
			}
		}()
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			held = append(held, c)
		}
	}()
	for _, server := range []string{"tls://" + closed, "tls://" + silent.Addr().String()} {
		m := newMultiDialer(300*time.Millisecond, []string{server}, nil)
		canceled, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := m.dial(canceled, "tcp"); err == nil {
			t.Fatalf("%s: dial under a canceled context succeeded", server)
		}
		if m.health[0].fails != 0 {
			t.Errorf("%s: a canceled dial counted as a failure", server)
		}
		for range benchAfter {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			if c, err := m.dial(ctx, "tcp"); err == nil {
				_ = c.Close()
				t.Fatalf("%s: dial succeeded", server)
			}
			cancel()
		}
		if !m.health[0].benched(time.Now()) {
			t.Errorf("%s: not benched after %d failed dials", server, benchAfter)
		}
	}
}
