package subenum_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/internal/labzone"
	"github.com/TMHSDigital/subenum/pkg/subenum"
)

// TestNamesSource covers #589: NamesSource, the CLI's -names, hands a scan
// full host names the caller already holds. Those under Domain are tested
// alongside Words and name "names" among their sources; the rest, and
// invalid ones, are dropped. Used directly, it gives the names under a
// domain, relative to it.
func TestNamesSource(t *testing.T) {
	src := subenum.NamesSource([]string{"legacy-api.example.test", "WWW.example.test.", "other.example.org", "bad name.example.test", "example.test"})
	got, err := src.Names(context.Background(), "example.test")
	if err != nil || !slices.Equal(got, []string{"legacy-api", "www"}) {
		t.Errorf("Names = %q, %v; want legacy-api and www", got, err)
	}

	z, err := labzone.Parse(strings.NewReader("@ NS ns1\nns1 A 127.0.0.1\nwww A 192.0.2.1\nlegacy-api A 192.0.2.10\n"))
	if err != nil {
		t.Fatal(err)
	}
	srv := dnstest.Start(t, z.Handler([]string{"example.test"}))
	results, stats, err := subenum.Scan(context.Background(), subenum.Config{
		Domain:   "example.test",
		Words:    []string{"www", "mail"},
		Resolver: srv.Addr,
		Types:    []string{"A"},
		Timeout:  10 * time.Second, // no flake under full-suite load (#452)
		Attempts: 2,
		Sources:  []subenum.Source{src},
	})
	if err != nil {
		t.Fatal(err)
	}
	sources := map[string][]string{}
	for _, r := range results {
		sources[r.Name] = r.Sources
	}
	want := map[string][]string{
		"www.example.test":        {"wordlist", "names"},
		"legacy-api.example.test": {"names"},
	}
	if len(sources) != len(want) {
		t.Errorf("results %v, want %v", sources, want)
	}
	for name, w := range want {
		if !slices.Equal(sources[name], w) {
			t.Errorf("%s: sources %q, want %q", name, sources[name], w)
		}
	}
	if stats.Total() != 3 || len(stats.SourcesFailed) != 0 {
		t.Errorf("stats = %+v, want www, mail and legacy-api tested and no failed source", stats)
	}

	// With no Words, only the names are tested.
	results, _, err = subenum.Scan(context.Background(), subenum.Config{
		Domain: "example.test", Words: []string{}, Resolver: srv.Addr, Types: []string{"A"},
		Timeout: 10 * time.Second, Attempts: 2, Sources: []subenum.Source{subenum.NamesSource([]string{"legacy-api.example.test"})},
	})
	if err != nil || len(results) != 1 || results[0].Name != "legacy-api.example.test" {
		t.Errorf("names only: results %+v, err %v", results, err)
	}
}
