package cli

// trait is one property of a flag beyond its declaration (#520).
type trait uint8

const (
	traitFile       trait = 1 << iota // takes a path: shells complete file names
	traitNoDefault                    // never taken from the config file or SUBENUM_*: it selects a mode or an action
	traitEnvRefused                   // a noDefault flag whose SUBENUM_* variable is an error, not ignored
	traitList                         // comma-separated values; the config file may give a JSON array
	traitRepeat                       // may be given more than once on the command line
	traitUnsaved                      // a resume may differ in it: it does not change what a scan queries
	traitPacing                       // may be given next to -resume to change how fast the rest goes
)

// flagTraits classifies every flag, one row each; a plain flag has a zero
// row. A new flag fails TestFlagTraitsCoverEveryFlag until it has a row,
// so its kind is decided once, here, instead of in several name-keyed
// lists. "h" and "help" are the flag package's own.
var flagTraits = map[string]trait{
	"attempts": traitPacing, "auto-rate": traitPacing, "axfr": 0, "ct": 0,
	"dL": traitFile, "depth": 0, "diff": traitFile, "diff-records": 0,
	"dns-server": traitList, "dry-run": traitNoDefault | traitEnvRefused, "exclude": traitList,
	"exclude-file": traitFile, "fail-on": traitList, "follow-records": 0, "force": 0, "format": 0,
	"hit-rate": 0, "hosts": traitFile, "inconclusive": traitFile, "lab-score": 0,
	"log-format": 0, "names": traitFile, "max-duration": traitUnsaved | traitPacing, "max-queries": 0,
	"no-abort": traitPacing, "no-wordlist": 0, "nsec-walk": 0, "nsec3-collect": 0, "o": traitFile | traitRepeat,
	"permute": 0, "permute-only": 0, "permute-w": traitFile | traitRepeat,
	"print-config": traitNoDefault | traitEnvRefused, "progress": traitUnsaved, "ptr": 0,
	"r": traitFile, "rate": traitPacing, "rate-per-resolver": traitPacing, "recursive": 0,
	"recursive-w": traitFile | traitRepeat, "resume": traitFile | traitNoDefault | traitEnvRefused,
	"retries": 0, "retry-inconclusive": 0, "sarif": traitFile, "seed": traitUnsaved,
	"seeds": traitFile, "show-records": 0, "silent": 0, "simulate": 0,
	"simulate-zone": traitFile, "sources": traitList, "srv": 0,
	"state": traitFile | traitUnsaved, "stats": traitFile, "t": traitPacing,
	"takeover-providers": traitFile, "takeover-providers-only": 0, "timeout": traitPacing,
	"tui": traitNoDefault | traitEnvRefused, "type": traitList, "v": traitUnsaved,
	"version": traitNoDefault, "config": traitFile | traitNoDefault, "w": traitFile | traitRepeat,
	"h": traitNoDefault, "help": traitNoDefault,
}

// flagsWith is the set of flags that have trait t.
func flagsWith(t trait) map[string]bool {
	set := map[string]bool{}
	for name, traits := range flagTraits {
		if traits&t != 0 {
			set[name] = true
		}
	}
	return set
}
