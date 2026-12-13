package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TMHSDigital/subenum/internal/output"
)

// namesList is a -names file as another tool writes it: a name the wordlist
// lacks, one it has, one under another domain, a comment and an invalid line.
const namesList = "legacy-api.example.com\nwww.example.com\nother.example.org\n# from subfinder\nbad name.example.com\n"

// TestE2ENames covers #589: -names tests another tool's names in the same
// run as the wordlist. A name the wordlist lacks is found with source
// names, one both have lists both, names under no target are skipped with a
// note, and the report has a names entry in sources.
func TestE2ENames(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	wl := writeFile(t, "w.txt", "www\n")
	names := writeFile(t, "names.txt", namesList)
	stats := filepath.Join(dir, "run.json")
	code, out := runCLIMerged(t, "-simulate", "-seed", "1", "-hit-rate", "100", "-w", wl, "-names", names,
		"-format", "jsonl", "-stats", stats, "-progress=false", "example.com")
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	got := map[string][]string{}
	for _, line := range strings.Split(out, "\n") {
		var r output.Result
		if json.Unmarshal([]byte(line), &r) == nil && r.Subdomain != "" {
			got[r.Subdomain] = r.Sources
		}
	}
	want := map[string][]string{
		"legacy-api.example.com": {"names"},
		"www.example.com":        {"wordlist", "names"},
	}
	for name, sources := range want {
		if !slices.Equal(got[name], sources) {
			t.Errorf("%s: sources %v, want %v (all: %v)", name, got[name], sources, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("results %v, want only %v", got, want)
	}
	for _, line := range []string{
		"Note: 2 -names lines are not valid names under any of the targets; skipped them",
		"-names: 2 names under example.com, 1 of them new candidates",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("output lacks %q\n%s", line, out)
		}
	}
	b, err := os.ReadFile(stats)
	if err != nil {
		t.Fatal(err)
	}
	var s output.Summary
	if err := json.Unmarshal(b, &s); err != nil || len(s.Targets) != 1 {
		t.Fatalf("stats (err %v): %s", err, b)
	}
	if src := s.Targets[0].Sources; len(src) != 1 || src[0].Name != "names" || src[0].Names != 2 || src[0].Found != 2 {
		t.Errorf("stats sources = %+v, want names with 2 names, 2 found", src)
	}
}

// TestE2ENamesSeedPermute covers #589: -names names seed -permute like a
// passive source's, so a variant of a name only the list holds is tested.
func TestE2ENamesSeedPermute(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "w.txt", "www\n")
	pw := writeFile(t, "pw.txt", "dev\n")
	names := writeFile(t, "names.txt", "legacy-api.example.com\n")
	code, out := runCLIMerged(t, "-simulate", "-seed", "1", "-hit-rate", "100", "-w", wl, "-names", names,
		"-permute", "-permute-w", pw, "-format", "jsonl", "-progress=false", "example.com")
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if !strings.Contains(out, `"subdomain":"legacy-api-dev.example.com"`) {
		t.Errorf("no permutation of the -names name legacy-api was found\n%s", out)
	}
}

// TestE2ENamesFlagRules covers #589's flag checks: -names counts as a
// candidate flag for -no-wordlist, -dry-run counts its names, and it cannot
// be used with -permute-only or read standard input with another flag.
func TestE2ENamesFlagRules(t *testing.T) {
	t.Parallel()
	names := writeFile(t, "names.txt", namesList)
	wl := writeFile(t, "w.txt", "www\n")

	code, out := runCLIMerged(t, "-simulate", "-seed", "1", "-hit-rate", "100", "-no-wordlist", "-names", names, "-format", "jsonl", "-progress=false", "example.com")
	if code != exitOK || !strings.Contains(out, `"subdomain":"legacy-api.example.com"`) || !strings.Contains(out, `"subdomain":"www.example.com"`) {
		t.Errorf("-no-wordlist -names: exit %d, want both names tested\n%s", code, out)
	}
	if code, out := runCLIMerged(t, "-dry-run", "-simulate", "-w", wl, "-names", names, "example.com"); code != exitOK || !strings.Contains(out, "candidates  2 ") {
		t.Errorf("-dry-run -names: exit %d, want 2 candidates (www, legacy-api)\n%s", code, out)
	}
	seeds := writeFile(t, "seeds.txt", "api.example.com\n")
	if code, out := runCLIMerged(t, "-simulate", "-permute-only", "-seeds", seeds, "-names", names, "example.com"); code != exitUsage ||
		!strings.Contains(out, "-permute-only cannot be used with -names") {
		t.Errorf("-permute-only -names: exit %d, want a usage error\n%s", code, out)
	}
	if code, out := runCLIMerged(t, "-simulate", "-w", "-", "-names", "-", "example.com"); code != exitUsage ||
		!strings.Contains(out, "-w, -names cannot all read standard input") {
		t.Errorf("-w - -names -: exit %d, want a usage error\n%s", code, out)
	}
}
