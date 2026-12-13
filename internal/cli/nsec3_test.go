package cli

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/dnssecwire"
)

// TestE2ENSEC3Collect covers #477 on lab 8 signed with NSEC3: the chain is
// gathered without asking for a name, the candidates it holds are tested
// first and name nsec3 among their sources, -stats reports the chain, a
// complete chain narrows -permute to the variants it holds, and a zone
// signed with plain NSEC or none is not collected.
func TestE2ENSEC3Collect(t *testing.T) {
	t.Parallel()
	zone := writeFile(t, "nsec3.zone", strings.Replace(lab8(t), "$DNSSEC nsec", "$DNSSEC nsec3", 1))
	wl := writeFile(t, "w.txt", "nope\nwww\nmail\n")
	stats := filepath.Join(t.TempDir(), "run.json")
	code, out := runCLIMerged(t, "-nsec3-collect", "-permute", "-simulate-zone", zone, "-w", wl, "-format", "jsonl", "-stats", stats, "-progress=false", "lab.example")
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{
		"no extra iterations and no salt",
		"the chain of lab.example holds 8 hashed names",
		"2 of the candidates under lab.example are in the chain; testing them first",
		"the NSEC3 chain is complete; testing only the 0 of",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	got := seenResults(t, lastJSONLines(out))
	for _, name := range []string{"www.lab.example", "mail.lab.example"} {
		if !slices.Equal(got[name].Sources, []string{"wordlist", "nsec3"}) {
			t.Errorf("%s: sources %v, want wordlist and nsec3", name, got[name].Sources)
		}
	}
	tg := axfrSummary(t, stats).Targets[0]
	if n := tg.NSEC3; n == nil || n.Hashes != 8 || !n.Complete || n.Matched != 2 || n.Found != 2 || n.Iterations != 0 || n.Queries == 0 {
		t.Errorf("nsec3 report %+v", tg.NSEC3)
	}

	// A plain-NSEC zone is the walk's: nothing is collected, and the report
	// says why.
	code, out = runCLIMerged(t, "-nsec3-collect", "-simulate-zone", "lab8", "-w", wl, "-stats", stats, "-progress=false", "lab.example")
	if code != exitOK || !strings.Contains(out, "-nsec3-collect: not collecting lab.example: the zone is signed with plain NSEC") {
		t.Errorf("plain NSEC: exit %d\n%s", code, out)
	}
	if n := axfrSummary(t, stats).Targets[0].NSEC3; n == nil || n.Hashes != 0 || !strings.Contains(n.Stop, "plain NSEC") {
		t.Errorf("plain NSEC report %+v", n)
	}
}

// TestNSEC3MatchesStopsWhenCanceled: matching the candidates against the
// chain looks at the context as it goes, so Ctrl-C ends it before every
// candidate is hashed; -permute is then not narrowed.
func TestNSEC3MatchesStopsWhenCanceled(t *testing.T) {
	p := dnssecwire.NSEC3Params{Algorithm: 1, Iterations: 3, Salt: []byte{0xaa}}
	chain := &dns.NSEC3Chain{Params: p, Complete: true, Hashes: [][dnssecwire.HashSize]byte{dnssecwire.Hash("www.example.test", p)}}
	names := make([]string, 3*matchCheckEvery)
	for i := range names {
		names[i] = fmt.Sprintf("n%d", i)
	}
	names[len(names)-1] = "www"
	first, matched, checked := nsec3Matches(context.Background(), "example.test", names[:10], names[10:], chain, nil)
	if checked != len(names) || !slices.Equal(first, []int{len(names) - 1}) || !slices.Equal(matched, []string{"www"}) {
		t.Fatalf("matched %v %v after %d", first, matched, checked)
	}
	if kept, ok := nsec3Narrow(context.Background(), "example.test", names, chain); !ok || !slices.Equal(kept, []string{"www"}) {
		t.Errorf("nsec3Narrow = %v, %v", kept, ok)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if first, _, checked := nsec3Matches(ctx, "example.test", names, nil, chain, nil); checked != 0 || len(first) != 0 {
		t.Errorf("canceled: checked %d, matched %v", checked, first)
	}
	if kept, ok := nsec3Narrow(ctx, "example.test", names, chain); ok || len(kept) != len(names) {
		t.Errorf("canceled: nsec3Narrow narrowed to %d, %v", len(kept), ok)
	}
}
