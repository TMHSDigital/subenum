package scan

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/dns"
)

func TestScopeMatching(t *testing.T) {
	sc := newScope([]string{"VPN.example.com.", "*.dev.example.com"})
	for name, want := range map[string]bool{
		"vpn.example.com":      true,
		"VPN.Example.com":      true,
		"dev.example.com":      false, // *.dev covers names below dev, not dev itself
		"api.dev.example.com":  true,
		"a.b.dev.example.com":  true,
		"www.example.com":      false,
		"api.devx.example.com": false,
		"x.vpn.example.com":    false,
	} {
		if got := sc.excluded(name); got != want {
			t.Errorf("excluded(%q) = %v, want %v", name, got, want)
		}
	}
	if (*scope)(nil).excluded("x.example.com") {
		t.Error("nil scope excluded a name")
	}
	// Excluder applies the same rules, from patterns parsed once (#349).
	excluded := Excluder([]string{"VPN.example.com.", "*.dev.example.com"})
	if !excluded("vpn.example.com") || !excluded("api.dev.example.com") || excluded("dev.example.com") {
		t.Error("Excluder does not match the scope's rules")
	}
	if Excluder(nil)("www.example.com") {
		t.Error("Excluder with no patterns excluded a name")
	}
	if err := ValidateExcludes([]string{"*.ok.example.com", "bad pattern"}); err == nil || !strings.Contains(err.Error(), "bad pattern") {
		t.Errorf("ValidateExcludes accepted an invalid pattern: %v", err)
	}
}

// manyPatterns is n "*.x" patterns for other programs' hosts, none of them
// under example.com, as a program with many targets lists out of scope.
func manyPatterns(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("*.svc%d.other-program%d.example-cdn.net", i, i%50)
	}
	return out
}

// TestScopeManyPatterns covers #579: with many "*.x" patterns a name is
// matched by its own suffixes, with the same results as checking every
// pattern, and without allocating.
func TestScopeManyPatterns(t *testing.T) {
	patterns := append(manyPatterns(1000), "*.dev.example.com", "*.Deep.A.B.example.com")
	sc := newScope(patterns)
	for name, want := range map[string]bool{
		"api.dev.example.com":                        true,
		"x.y.dev.example.com":                        true,
		"dev.example.com":                            false,
		"x.deep.a.b.example.com":                     true,
		"X.DEEP.A.B.EXAMPLE.COM":                     true,
		"deep.a.b.example.com":                       false,
		"www.example.com":                            false,
		"a.svc7.other-program7.example-cdn.net":      true,
		"svc7.other-program7.example-cdn.net":        false,
		"a.svc7.other-program8.example-cdn.net":      false,
		"a.b.svc999.other-program49.example-cdn.net": true,
	} {
		if got := sc.excluded(name); got != want {
			t.Errorf("excluded(%q) = %v, want %v", name, got, want)
		}
	}
	if !sc.subtreeExcluded("dev.example.com") || sc.subtreeExcluded("example.com") || sc.subtreeExcluded("") {
		t.Error("subtreeExcluded does not match the patterns")
	}
	if allocs := testing.AllocsPerRun(100, func() { sc.excluded("www.api.staging.example.com") }); allocs != 0 {
		t.Errorf("excluded allocated %v times per name, want 0", allocs)
	}
}

// BenchmarkExcluded measures one scope check, the dispatcher's per-candidate
// cost under -exclude (#579).
func BenchmarkExcluded(b *testing.B) {
	for _, n := range []int{10, 100, 1000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			sc := newScope(manyPatterns(n))
			b.ReportAllocs()
			for b.Loop() {
				sc.excluded("www.api.staging.example.com")
			}
		})
	}
}

// BenchmarkRun1MExclude1000 is BenchmarkRun1M with 1000 "*.x" patterns that
// match nothing under the target (#579).
func BenchmarkRun1MExclude1000(b *testing.B) {
	entries := makeEntries(1_000_000)
	patterns := manyPatterns(1000)
	for b.Loop() {
		cfg := Config{
			Domain:      "example.com",
			Entries:     entries,
			Concurrency: 50,
			Timeout:     time.Second,
			Simulate:    true,
			Attempts:    1,
			Exclude:     patterns,
		}
		events := make(chan Event, 64)
		go Run(context.Background(), cfg, events)
		for range events {
		}
	}
}

// TestScopeIDNPatterns covers #152: IDN patterns are accepted and matched in
// punycode, as targets are scanned.
func TestScopeIDNPatterns(t *testing.T) {
	// İ is mapped by IDNA in its original case, not lowercased to ASCII i
	// first, which would exclude another domain (#588).
	patterns := []string{"mail.bücher.de", "*.dev.Bücher.de", "*." + string(rune(0x0130)) + "stanbul.com"}
	if err := ValidateExcludes(patterns); err != nil {
		t.Fatalf("ValidateExcludes rejected IDN patterns: %v", err)
	}
	sc := newScope(patterns)
	for name, want := range map[string]bool{
		"mail.xn--bcher-kva.de":    true,
		"api.dev.xn--bcher-kva.de": true,
		"www.xn--bcher-kva.de":     false,
		"www.xn--istanbul-o0e.com": true,
		"www.istanbul.com":         false,
	} {
		if got := sc.excluded(name); got != want {
			t.Errorf("excluded(%q) = %v, want %v", name, got, want)
		}
	}
}

// TestRunExcludeSendsNoQueriesInBranch is #87's done-when: a recursive scan
// with -exclude '*.dev.example.com' never queries under that branch, wildcard
// probes included, and accounts for the excluded candidates.
func TestRunExcludeSendsNoQueriesInBranch(t *testing.T) {
	var mu sync.Mutex
	var queried []string
	addr, stop := startUDPDNSAction(t, func(name string) dnsAction {
		mu.Lock()
		queried = append(queried, name)
		mu.Unlock()
		if name == "dev.example.com" || name == "www.example.com" || strings.HasSuffix(name, ".dev.example.com") {
			return dnsAction{ip: [4]byte{192, 0, 2, 1}, hit: true}
		}
		return dnsAction{}
	})
	defer stop()

	cfg := Config{
		Domain: "example.com", Entries: []string{"dev", "www", "api"}, Concurrency: 2,
		Timeout: time.Second, Attempts: 1, Types: []string{"A"}, Recursive: true, Depth: 3,
		Exclude:  []string{"*.dev.example.com"},
		Resolver: dns.NewResolver(time.Second, addr), DNSServer: addr,
	}
	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)
	done, errs, _ := collect(events)
	if len(errs) != 0 || done == nil {
		t.Fatalf("errs=%v done=%v", errs, done)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, q := range queried {
		if strings.HasSuffix(q, ".dev.example.com") {
			t.Fatalf("queried %s inside the excluded branch; all queries: %v", q, queried)
		}
	}
	// dev's three children are excluded at depth 2. www's children are in
	// scope: www.www, dev.www, api.www.
	if done.Stats.Excluded != 3 {
		t.Errorf("Excluded = %d, want 3", done.Stats.Excluded)
	}
}

func TestRunRefusesOutOfScopeTarget(t *testing.T) {
	cfg := Config{Domain: "a.corp.example.com", Entries: []string{"www"}, Concurrency: 1,
		Simulate: true, HitRate: 1, Attempts: 1, Exclude: []string{"*.corp.example.com"}}
	events := make(chan Event, 8)
	go Run(context.Background(), cfg, events)
	_, errs, _ := collect(events)
	if len(errs) != 1 || !strings.Contains(errs[0].Message, "out of scope") {
		t.Fatalf("errs = %v, want an out-of-scope refusal", errs)
	}
}
