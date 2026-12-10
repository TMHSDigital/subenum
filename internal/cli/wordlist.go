package cli

import (
	"bytes"
	"io"
	"path"
	"strings"

	"github.com/TMHSDigital/subenum/data"
	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/wordlist"
)

// bundledWordlistName is how notices refer to the embedded list (#63).
const bundledWordlistName = wordlist.BundledName

// labWordlistName is how notices refer to the lab scenarios' embedded list,
// the default under a built-in -simulate-zone scenario (#354).
const labWordlistName = "built-in lab wordlist"

// usesLabWords reports whether a run reads the lab wordlist: a built-in
// -simulate-zone scenario with no -w at all. -w "" still picks the bundled
// list, as Lab 4 asks.
func usesLabWords(f cliFlags) bool {
	if f.wordlists.chosen {
		return false
	}
	_, ok := builtinLab(f.simZone)
	return ok
}

// defaultWordlistName names the list a run without -w reads.
func defaultWordlistName(f cliFlags) string {
	if usesLabWords(f) {
		return labWordlistName
	}
	return bundledWordlistName
}

// wordlistPaths is the repeatable -w flag (#199). Each -w adds a file; the
// files are read in order and their lines concatenated, so Prepare dedupes
// across them.
//
// A config-file or SUBENUM_W value is a default: it is replaced, not added
// to, by a later source or by the first -w on the command line.
type wordlistPaths struct {
	paths   []string
	replace bool // the current paths are a default; the next Set replaces them
	chosen  bool // -w was given, even as "": no lab-wordlist default (#354)
}

func (w *wordlistPaths) String() string {
	if w == nil {
		return ""
	}
	return strings.Join(w.paths, ",")
}

// Set adds a path. An empty value adds nothing, so -w "" still means the
// bundled list.
func (w *wordlistPaths) Set(v string) error {
	w.chosen = true
	if w.replace {
		w.paths, w.replace = nil, false
	}
	if v != "" {
		w.paths = append(w.paths, v)
	}
	return nil
}

// markDefault records that the current paths came from the config file or
// the environment rather than the command line.
func (w *wordlistPaths) markDefault() { w.replace = true }

// list returns the paths, for -print-config.
func (w *wordlistPaths) list() []string { return w.paths }

// readsStdin reports whether any -w entry is "-".
func (w *wordlistPaths) readsStdin() bool { return countStdin(w.paths) > 0 }

// describe names the wordlists for notices: the paths, comma-separated.
func (w *wordlistPaths) describe() string { return strings.Join(w.paths, ", ") }

// readsWordlists reports whether the run reads its -w files: not under
// -permute-only, which has no main pass (#376), nor -hosts, which reads full
// host names instead (#351). The prepare functions and the resume state's
// input digests share these guards, so a file the run skips is never
// required or hashed (#480).
func readsWordlists(f cliFlags) bool {
	return !f.permuteOnly && !f.noWordlist && f.hostsFile == ""
}

// readsDeepWords reports whether the run reads its -recursive-w files: only
// a recursive scan deeper than one level uses them (#403).
func readsDeepWords(f cliFlags) bool {
	return len(f.deepWords.paths) > 0 && f.recursive && f.depth >= 2
}

// readsPermuteWords reports whether the run reads its -permute-w files: only
// when a permute pass runs (#376).
func readsPermuteWords(f cliFlags) bool {
	return len(f.permuteWords.paths) > 0 && (f.permute || f.seedsFile != "" || f.permuteOnly)
}

// prepareWordlist normalizes the lines of every -w file in order, or the
// bundled list when -w is not set, as it reads them: the raw lines of a
// multi-million-line list are never all held at once (#248).
func prepareWordlist(f cliFlags, in *runtimeInputs) (*wordlist.Prepared, error) {
	pr := wordlist.NewPreparer()
	if f.permuteOnly || f.noWordlist {
		// No wordlist: -permute-only has no main pass, the -seeds
		// permutations are its only candidates (#376); -no-wordlist's main
		// pass tests only the names the candidate flags add (#527).
		return pr.Prepared(), nil
	}
	if f.hostsFile != "" {
		// Full host names, kept to the targets by the caller (#351).
		var err error
		if f.hostsFile == wordlist.Stdin && in.stdin != nil {
			err = wordlist.EachLine(in.stdin, pr.Add)
		} else {
			err = wordlist.EachLineOf(f.hostsFile, pr.Add)
		}
		if err != nil {
			return nil, err
		}
		return pr.Prepared(), nil
	}
	if len(f.wordlists.paths) == 0 {
		src := io.Reader(strings.NewReader(data.Subdomains5k))
		if usesLabWords(f) {
			// A built-in scenario brings its own list (#354).
			b, err := labFiles.ReadFile(path.Join(labDir, "words.txt"))
			if err != nil {
				return nil, err
			}
			src = bytes.NewReader(b)
		}
		if err := wordlist.EachLine(src, pr.Add); err != nil {
			return nil, err
		}
		return pr.Prepared(), nil
	}
	return prepareFiles(f.wordlists.paths, in)
}

// prepareFiles normalizes the lines of each file in paths, in order; "-" is
// standard input.
func prepareFiles(paths []string, in *runtimeInputs) (*wordlist.Prepared, error) {
	pr := wordlist.NewPreparer()
	for _, p := range paths {
		var err error
		if p == wordlist.Stdin && in.stdin != nil {
			err = wordlist.EachLine(in.stdin, pr.Add)
		} else {
			err = wordlist.EachLineOf(p, pr.Add)
		}
		if err != nil {
			return nil, err
		}
	}
	return pr.Prepared(), nil
}

// prepareDeepWordlist reads the -recursive-w files, the labels a recursive
// scan tries below depth 1 (#403). Nil when the run has none, or is not
// recursive, so each level tries the -w list.
func prepareDeepWordlist(f cliFlags, in *runtimeInputs) (*wordlist.Prepared, error) {
	if !readsDeepWords(f) {
		return nil, nil
	}
	return prepareFiles(f.deepWords.paths, in)
}

// preparePermuteWords reads the -permute-w files, the words -permute
// combines with each seed name instead of the built-in list (#376). Nil
// when the run has none, or runs no permute pass.
func preparePermuteWords(f cliFlags, in *runtimeInputs) ([]string, error) {
	if !readsPermuteWords(f) {
		return nil, nil
	}
	pr, err := prepareFiles(f.permuteWords.paths, in)
	if err != nil {
		return nil, err
	}
	// Empty but not nil when no line is valid, so the caller can say so.
	words, _, _ := pr.For("")
	return append([]string{}, words...), nil
}

// srvNames returns -srv's built-in service names (#419).
func srvNames() []string { return candidates.ServiceNames() }

// countStdin counts the "-" entries in paths.
func countStdin(paths []string) int {
	n := 0
	for _, p := range paths {
		if p == wordlist.Stdin {
			n++
		}
	}
	return n
}
