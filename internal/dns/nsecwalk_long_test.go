package dns_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/internal/labzone"
)

func walkZone(t *testing.T, src string, skip func(string) bool) dns.WalkResult {
	t.Helper()
	z, err := labzone.Parse(strings.NewReader("$DNSSEC nsec\n@ A 192.0.2.1\n" + src))
	if err != nil {
		t.Fatal(err)
	}
	srv := dnstest.Start(t, z.Handler([]string{"example.test"}))
	return dns.WalkNSEC(context.Background(), srv.Addr, "example.test", dns.WalkOptions{Timeout: 2 * time.Second, Skip: skip})
}

// TestWalkNSECPastLongNames covers #560: the walk goes on past an owner
// name too long to put \000 in front of, and past an excluded subtree under
// a 63-octet label, to the names after them.
func TestWalkNSECPastLongNames(t *testing.T) {
	l := strings.Repeat("a", 63)
	long := l + "." + l + "." + l + "." + strings.Repeat("b", 47) // 252 octets under example.test
	res := walkZone(t, long+" A 192.0.2.2\nzzz A 192.0.2.3\n", nil)
	if !slices.Contains(res.Names, "zzz") || res.Stop != "" {
		t.Errorf("after a 252-octet name: names %d, stop %q; want zzz and a complete walk", len(res.Names), res.Stop)
	}

	l63 := strings.Repeat("m", 63)
	excluded := "." + l63 + ".sub.example.test"
	res = walkZone(t, "sub A 192.0.2.2\n"+l63+".sub A 192.0.2.3\nx."+l63+".sub A 192.0.2.4\nzz.sub A 192.0.2.5\nzzz A 192.0.2.6\n",
		func(n string) bool { return strings.HasSuffix(n, excluded) })
	if !slices.Contains(res.Names, "zz.sub") || !slices.Contains(res.Names, "zzz") {
		t.Errorf("excluded subtree under a 63-octet label: names %v, stop %q; want zz.sub and zzz", res.Names, res.Stop)
	}
}
