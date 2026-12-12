package dns_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/internal/labzone"
)

// TestCNAMEChainEnd covers #573: a CNAME query's answer holds only the
// name's own alias, so the CNAME reported is the end of the chain, found
// from the A and AAAA answers when they are asked too and by following the
// chain otherwise, and the takeover hint is decided from that end.
func TestCNAMEChainEnd(t *testing.T) {
	z, err := labzone.Parse(strings.NewReader("@ A 192.0.2.1\nwww CNAME cdn\ncdn CNAME d1.cloudfront.net.\ndirect CNAME d1.cloudfront.net.\n"))
	if err != nil {
		t.Fatal(err)
	}
	srv := dnstest.Start(t, z.Handler([]string{"lab.example"}))
	r := dns.NewResolver(2*time.Second, srv.Addr)
	defer dns.CloseIdleConnections(r)
	for _, types := range [][]string{{"A", "AAAA", "CNAME"}, {"CNAME"}} {
		l := dns.Lookup{Resolver: r, Timeout: 2 * time.Second, Attempts: 1, Types: types}
		hints := map[string]string{}
		for _, name := range []string{"www.lab.example", "direct.lab.example"} {
			recs, _ := l.Resolve(context.Background(), name)
			var cname string
			for _, rec := range recs {
				if rec.Type == "CNAME" {
					cname = rec.Value
				}
			}
			if cname != "d1.cloudfront.net" {
				t.Errorf("types %v: %s CNAME = %q (records %v), want the chain's end d1.cloudfront.net", types, name, cname, recs)
			}
			hints[name] = dns.TakeoverHint(context.Background(), l, recs)
		}
		if !strings.Contains(hints["direct.lab.example"], "cloudfront") || hints["www.lab.example"] != hints["direct.lab.example"] {
			t.Errorf("types %v: hints %v, want www (two hops) to get direct's cloudfront hint", types, hints)
		}
	}
}
