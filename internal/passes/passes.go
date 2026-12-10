// Package passes holds what follows a scan's main pass, shared by the
// command line, the TUI, the library and the MCP server (#506): the order
// (permute, then PTR), the one -max-queries budget the passes share, the
// flat scan each later pass runs, and the notices they print.
//
// Each later pass:
//   - is flat: one level deep, and follow-records off, since it tests
//     variants or what PTR records named, not what records point at;
//   - reuses the main pass's wildcard check (#464);
//   - tests what the passes before it left of MaxQueries (#478).
//
// The permute pass takes its seeds from the main pass's names only, so a
// resumed pass rebuilds the same candidate list.
package passes

import (
	"fmt"

	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/ptrpass"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// Remaining is what maxQueries leaves for a later pass once spent names
// were tested; ok is false when nothing is left. A maxQueries of 0 is
// unlimited: 0 and true.
func Remaining(maxQueries int, spent int64) (left int, ok bool) {
	if maxQueries <= 0 {
		return 0, true
	}
	left = maxQueries - int(spent)
	return left, left > 0
}

// Untested is the EventDone of a pass whose n candidates were all left
// untested because the passes before it spent MaxQueries: they count as
// skipped by the cap, as in a pass that ran into it.
func Untested(n int) scan.Event {
	return scan.Event{Kind: scan.EventDone, Total: int64(n), Stats: scan.Stats{Skipped: int64(n)}}
}

// Flat is cfg for a later pass over entries: one level deep, follow-records
// off, no extra or deeper entries, the wildcard check wc of the passes
// before it, and left as its MaxQueries when cfg has a budget.
func Flat(cfg scan.Config, entries []string, left int, wc *scan.WildcardCheck) scan.Config {
	cfg.Entries, cfg.Extra, cfg.RecursiveEntries = entries, nil, nil
	cfg.Recursive, cfg.Depth, cfg.FollowRecords = false, 1, false
	cfg.WildcardCheck = wc
	if cfg.MaxQueries > 0 {
		cfg.MaxQueries = left
	}
	return cfg
}

// Permutations are the permute pass's candidates for target: the variants
// of the main pass's names found, plus any seeds, that are none of entries
// and extra (already tested), with the counts the notices give. words nil
// is the built-in list.
func Permutations(target string, found []string, seeds map[string]struct{}, words, entries, extra []string) (rel, cands []string, tooLong int, capped bool) {
	rel = candidates.RelativeSeeds(target, found, seeds)
	if len(rel) == 0 {
		return nil, nil, 0, false
	}
	cands, tooLong, capped = candidates.Permutations(target, words, entries, rel, extra)
	return rel, cands, tooLong, capped
}

// Terms name the settings in a front end's own words, for the notices.
type Terms struct {
	MaxQueries  string // "the -max-queries budget", "Max Names", "MaxQueries"
	MaxDuration string // "-max-duration", "Max Duration", "MaxDuration"
	Exclude     string // "-exclude", "Exclude"
}

// Note is one line a pass reports; Warning marks one that degrades it.
type Note struct {
	Text    string
	Warning bool
}

// PermutationStart is the permute pass's opening notes: a candidate list
// cut at MaxPermutations, and candidates too long to look up.
func PermutationStart(seeds, tooLong int, capped bool) []Note {
	var notes []Note
	if capped {
		notes = append(notes, Note{Text: fmt.Sprintf("%d seed names give more than %d candidates; the pass stops building them there, taking the seeds in sorted order", seeds, candidates.MaxPermutations)})
	}
	if tooLong > 0 {
		notes = append(notes, Note{Text: fmt.Sprintf("skipped %d candidates longer than 253 characters", tooLong)})
	}
	return notes
}

// PermutationRun is the line a permute pass that runs opens with.
func PermutationRun(cands, seeds int) string {
	return fmt.Sprintf("%d candidates from %d seed names", cands, seeds)
}

// PermutationSpent is the line for a permute pass the scan left no budget.
func PermutationSpent(t Terms, maxQueries, cands int) string {
	return fmt.Sprintf("%s of %d was spent by the scan; %d candidates not tested", t.MaxQueries, maxQueries, cands)
}

// PTRNoAddresses is the line for a PTR pass with nothing to look up.
const PTRNoAddresses = "no public addresses to look up"

// PTRLookups is what the PTR lookups report, in this order: failed
// lookups (a warning), addresses Exclude ruled out, addresses MaxQueries
// left unasked, and MaxDuration running out.
func PTRLookups(t Terms, lk ptrpass.Lookups, addresses, maxQueries int) []Note {
	var notes []Note
	if lk.Failed > 0 {
		notes = append(notes, Note{Text: ptrpass.FailedNote(int64(lk.Failed), int64(lk.Asked)), Warning: true})
	}
	if lk.Excluded > 0 {
		notes = append(notes, Note{Text: fmt.Sprintf("skipped %d addresses whose reverse names %s rules out", lk.Excluded, t.Exclude)})
	}
	if lk.Capped > 0 {
		notes = append(notes, Note{Text: fmt.Sprintf("%s of %d left %d addresses unasked", t.MaxQueries, maxQueries, lk.Capped)})
	}
	if lk.Expired {
		notes = append(notes, Note{Text: fmt.Sprintf("%s ran out after %d of %d addresses", t.MaxDuration, lk.Asked, addresses)})
	}
	return notes
}

// PTRNames is the line on what the PTR records gave.
func PTRNames(lk ptrpass.Lookups, cands int, under string) string {
	return fmt.Sprintf("%d addresses gave %d names, %d of them new under %s", lk.Asked, len(lk.Names), cands, under)
}

// PTRSpent is the line for a PTR pass the passes before it left no budget.
func PTRSpent(t Terms, maxQueries, cands int) string {
	return fmt.Sprintf("%s of %d was spent by the scan; %d names the PTR records gave were not tested", t.MaxQueries, maxQueries, cands)
}
