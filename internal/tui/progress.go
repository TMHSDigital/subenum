package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"

	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/checkpoint"
	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/passes"
	"github.com/TMHSDigital/subenum/internal/passive"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// DefaultStateFile is where "save progress" writes when -state names no
// other file, as the CLI's interrupted runs do.
const DefaultStateFile = "subenum-resume.json"

// stateFile is a stopped TUI scan's progress in the CLI's resume state
// format (#609): `subenum -resume` continues it, and so does
// `subenum -tui -resume`. TestTUISavedProgressResumesInTheCLI keeps the two
// in step.
type stateFile struct {
	Version int                 `json:"version"`
	Args    []string            `json:"args"`
	Inputs  map[string]string   `json:"inputs"`
	Targets []checkpoint.Target `json:"targets"`
}

// formArgs is the command line that scans what the form held: every field
// as its flag, a toggle as -flag=true or false, so the defaults a later run
// reads from SUBENUM_* or a config file cannot change it. A gated field is
// left out while its toggle is off, as the form does. A simulated scan pins
// its seed, so the rest simulates the same answers.
func formArgs(c savedConfig, domain string, seed uint64) []string {
	var args []string
	for _, spec := range formFields {
		name := spec.flagName()
		if name == "" { // the Domain field: the argument, last
			continue
		}
		if spec.gate != 0 {
			if on, ok := formFields[spec.gate].saved(&c).(*bool); ok && !*on {
				continue
			}
		}
		switch p := spec.saved(&c).(type) {
		case *string:
			if *p != "" {
				args = append(args, "-"+name, *p)
			}
		case *int:
			if *p != 0 {
				args = append(args, "-"+name, strconv.Itoa(*p))
			}
		case *bool:
			args = append(args, fmt.Sprintf("-%s=%t", name, *p != spec.negate))
		}
	}
	if c.Simulate && c.Lab == "" {
		args = append(args, "-seed", strconv.FormatUint(seed, 10))
	}
	return append(args, "--", domain)
}

// inputDigests fingerprints the files the scan read, as the CLI's state
// does, so a resume refuses a changed one.
func inputDigests(c savedConfig) (map[string]string, error) {
	out := map[string]string{}
	paths := []string{c.Wordlist, c.Hosts}
	if c.NoWordlist || c.Hosts != "" {
		paths[0] = "" // not read
	}
	if _, inline := dns.InlineResolvers(c.Resolvers); !inline {
		paths = append(paths, c.Resolvers)
	}
	for _, p := range paths {
		d, err := checkpoint.FileDigest(expandHome(p))
		if err != nil {
			return nil, err
		}
		if d != "" {
			out[p] = d
		}
	}
	return out, nil
}

// canSaveProgress reports whether the scan that just ended can be saved
// for a resume: one target whose main pass stopped early, before any pass
// after it, without asking the zone's name servers, whose answers the
// TUI's state does not keep.
func (m Model) canSaveProgress(done scan.Event) bool {
	return len(m.vals.targets) <= 1 && !m.vals.zoneLookup() && m.scanView.stage == stageMain && !done.Stopped &&
		(done.Stats.Expired || done.Stats.Aborted || m.scanView.aborted)
}

// progressTarget is the stopped main pass done as the resume state's
// target: its results, its position and counts less what a resume repeats,
// and what each source gave, so the resume tests the same candidates.
func (m Model) progressTarget(done scan.Event) checkpoint.Target {
	final := checkpoint.WithoutRepeat(done)
	t := checkpoint.Target{
		Domain: m.vals.Domain, RootDone: int(final.Stats.RootDone), Stats: final.Stats, Processed: final.Processed, Total: final.Total,
		Results: []output.Result{}, Pending: checkpoint.SavePending(final.Stats.Pending), Entries: checkpoint.EntryDigest(m.entries),
	}
	for _, line := range m.scanView.results {
		t.Results = append(t.Results, line.res)
	}
	if len(m.lookups) > 0 {
		t.Sources = make(map[string][]string, len(m.lookups))
		for _, l := range m.lookups {
			if l.Fetched {
				t.Sources[l.Source] = l.Names
			} else {
				t.Sources[l.Source] = []string{} // the scan started without it (#237)
			}
		}
	}
	return t
}

// saveProgress writes the stopped scan's state to path, a new file 0600
// as the CLI's is, and returns the line that says how to continue it.
func (m Model) saveProgress(path string) (string, error) {
	inputs, err := inputDigests(m.vals.saved)
	if err != nil {
		return "", err
	}
	st := stateFile{Version: checkpoint.StateVersion, Args: formArgs(m.vals.saved, m.vals.Domain, m.seed), Inputs: inputs,
		Targets: []checkpoint.Target{*m.progress}}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return "", err
	}
	if err := output.WriteFilePrivate(path, append(data, '\n'), path != DefaultStateFile); err != nil {
		return "", err
	}
	return fmt.Sprintf("Saved progress to %s; continue with: subenum -resume %s (or subenum -tui -resume %s)", path, path, path), nil
}

// replayLookups are the source lookups a resumed scan reuses: the names
// each source gave the stopped scan, so the candidates are the same and in
// the same order (#237).
func replayLookups(sources []string, saved map[string][]string) ([]sourceLookup, bool) {
	out := make([]sourceLookup, 0, len(sources))
	for _, name := range sources {
		names, ok := saved[name]
		if !ok {
			return nil, false
		}
		out = append(out, sourceLookup{Lookup: passive.Lookup{Source: name, Names: names, Fetched: true}})
	}
	return out, true
}

// resumeRun sends the stopped scan's results, then scans from where it
// stopped, as the CLI's restoredTarget and mainPass do (#73, #609): a
// name found again past the resume point is counted once, and the final
// event joins both parts.
func resumeRun(ctx context.Context, cfg scan.Config, t *checkpoint.Target, out chan<- scan.Event) {
	defer close(out)
	restored := make(map[string]bool, len(t.Results))
	names := make([]string, 0, len(t.Results))
	for _, r := range t.Results {
		ev := scan.Event{Kind: scan.EventResult, Result: r.Result, Followed: slices.Equal(r.Sources, candidates.FromRecords)}
		select {
		case out <- ev:
		case <-ctx.Done():
		}
		restored[r.Subdomain] = true
		names = append(names, r.Subdomain)
	}
	pass := &checkpoint.Pass{RootDone: t.RootDone, Stats: t.Stats, Processed: t.Processed, Total: t.Total, Found: int64(len(t.Results)),
		Pending: slices.Clone(t.Pending)}
	cfg.ResumeFrom, cfg.ResumeParents = t.RootDone, names
	if cfg.FollowRecords {
		cfg.ResumeFollow = checkpoint.RecordTargets(t.Results)
	}
	if cfg.RetryInconclusive {
		cfg.RetryPrior = pass.TakePending()
	}
	left, ok := passes.Remaining(cfg.MaxQueries, pass.Processed)
	if !ok {
		out <- pass.Event() // MaxQueries was spent before the stop
		return
	}
	if cfg.MaxQueries > 0 {
		cfg.MaxQueries = left
	}
	in := make(chan scan.Event, 128)
	go scan.Run(ctx, cfg, in)
	var refound checkpoint.Refound
	for ev := range in {
		switch {
		case ev.Kind == scan.EventResult && restored[ev.Result.Subdomain]:
			refound.Add(ev.Result)
			continue
		case ev.Kind == scan.EventDone:
			ev = pass.Merge(checkpoint.WithoutRefound(ev, refound))
		}
		out <- ev
	}
}
