package cli

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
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
