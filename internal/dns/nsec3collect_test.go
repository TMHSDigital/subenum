package dns_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
