package dns

import (
	"context"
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
