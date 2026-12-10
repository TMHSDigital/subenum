package cli

import (
	"flag"
	"slices"
	"strings"
	"testing"
)

// TestFlagTraitsCoverEveryFlag covers #520: every flag has a row in
// flagTraits, a zero row for a plain flag, so a new flag cannot be added
// without deciding whether it takes a file, a list, a pacing change and
// so on; and every row names a flag.
func TestFlagTraitsCoverEveryFlag(t *testing.T) {
	_, _, fs, err := parseFlagsWith(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{"h": true, "help": true} // the flag package's own
	fs.VisitAll(func(f *flag.Flag) {
		seen[f.Name] = true
		if _, ok := flagTraits[f.Name]; !ok {
			t.Errorf("-%s has no row in flagTraits; add one (0 for a plain flag)", f.Name)
		}
	})
	for name := range flagTraits {
		if !seen[name] {
			t.Errorf("flagTraits has a row for -%s, which is not a flag", name)
		}
	}
	for name, tr := range flagTraits {
		if tr&traitEnvRefused != 0 && tr&traitNoDefault == 0 {
			t.Errorf("-%s is env-refused but not no-default", name)
		}
	}
}

// TestStdinReadersCoverEveryStdinFlag covers #520: every flag whose help
// offers "-" for standard input is one stdinReaders names, so two of them
// cannot both claim it (#378).
func TestStdinReadersCoverEveryStdinFlag(t *testing.T) {
	_, _, fs, err := parseFlagsWith(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	fs.VisitAll(func(fl *flag.Flag) {
		if !strings.Contains(fl.Usage, "- for stdin") {
			return
		}
		n++
		f, _, _, err := parseFlagsWith([]string{"-" + fl.Name, "-"}, nil, nil)
		if err != nil {
			t.Fatalf("-%s -: %v", fl.Name, err)
		}
		if !slices.Contains(stdinReaders(f), "-"+fl.Name) {
			t.Errorf("-%s takes - for stdin, but stdinReaders does not name it", fl.Name)
		}
	})
	if n < 5 {
		t.Errorf("only %d flags offer - for stdin; the help wording changed?", n)
	}
}
