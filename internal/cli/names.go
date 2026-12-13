package cli

import (
	"strings"

	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/passive"
	"github.com/TMHSDigital/subenum/internal/wordlist"
)

// listSource is what -names proposes for target (#589): the file's names
// under it, relative, as a source that always "fetched", since nothing can
// fail once the file is read.
func listSource(target string, lines []string) targetSource {
	return targetSource{Source: candidates.Names, Names: wordlist.NamesUnder(target, lines), Fetched: true}
}

// namesOutside counts the -names lines that give no name under any of the
// targets, being outside them all or invalid, so a list written for another
// domain is noticed (#589). Blank lines and comments are not counted.
func namesOutside(lines, targets []string) int {
	n := 0
	for _, line := range lines {
		name := strings.TrimSpace(line)
		if name == "" || strings.HasPrefix(name, "#") {
			continue
		}
		under := false
		for _, t := range targets {
			if len(wordlist.NamesUnder(t, []string{name})) > 0 {
				under = true
				break
			}
		}
		if !under {
			n++
		}
	}
	return n
}

// sourceLabel names a candidate source in the lines that say how many
// names it added: a passive source's label, or the flag for -names.
func sourceLabel(source string) string {
	if source == candidates.Names {
		return "-names"
	}
	return passive.Labels[source]
}
