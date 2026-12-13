package subenum

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/TMHSDigital/subenum/internal/checkpoint"
	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// Checkpoint is where a stopped scan can go on from (#609): what it found,
// how far down its candidates it got, and what each of Sources returned, so
// a resumed scan tests the same candidates in the same order. A scan that
// MaxDuration, a reliability abort or a cancelled context stopped before
// its candidates ran out sets Stats.Checkpoint; pass it back as
// Config.ResumeFrom, with the same settings, to test the rest. The bytes
// are opaque: store them as they are, and do not build or edit one.
type Checkpoint []byte

// ErrCheckpointMismatch is returned when Config.ResumeFrom was saved by a
// scan with other settings than the ones given: a different domain, words,
// record types, sources, exclusions or any other setting that decides
// which names are tested and how. Settings that only pace a scan (Rate,
// Timeout, Attempts, Concurrency, MaxDuration, AutoRate, NoAbort) may
// differ.
var ErrCheckpointMismatch = errors.New("subenum: ResumeFrom was saved by a scan with other settings")

// checkpointVersion is the format of a Checkpoint's JSON; a checkpoint of
// another version is refused.
const checkpointVersion = 1

// savedScan is a Checkpoint's content: the target's progress in the CLI's
// resume state format (internal/checkpoint), and what the library needs
// besides.
type savedScan struct {
	Version  int               `json:"version"`
	Settings string            `json:"settings"`       // settingsDigest of the scan that saved it
	Seed     uint64            `json:"seed,omitempty"` // a simulated scan's seed, so the rest simulates the same answers
	Failed   []string          `json:"sources_failed,omitempty"`
	Target   checkpoint.Target `json:"target"`
}

// settingsDigest fingerprints what decides which names a scan tests and how
// it reports them, so a checkpoint is resumed only by an equivalent scan.
func settingsDigest(cfg Config, o scan.Options, labels []string) string {
	key := struct {
		Domain, Entries, Deep, Resolver                         string
		Types, Exclude, Labels, Pool                            []string
		Recursive, Follow, Service, Simulate, Force, Retry, PTR bool
		Depth, HitRate, MaxQueries                              int
	}{
		Domain: o.Domain, Entries: checkpoint.EntryDigest(o.Entries), Deep: checkpoint.EntryDigest(o.RecursiveEntries), Resolver: o.DNSServer,
		Types: o.Types, Exclude: o.Exclude, Labels: labels, Pool: cfg.ResolverPool,
		Recursive: o.Recursive, Follow: o.FollowRecords, Service: cfg.ServiceNames, Simulate: o.Simulate, Force: o.Force,
		Retry: o.RetryInconclusive, PTR: cfg.PTR, Depth: o.Depth, HitRate: o.HitRate, MaxQueries: o.MaxQueries,
	}
	b, err := json.Marshal(key)
	if err != nil { // plain values: cannot fail
		panic(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// loadCheckpoint reads cfg.ResumeFrom for a scan with these settings.
func loadCheckpoint(cp Checkpoint, settings string) (*savedScan, error) {
	var s savedScan
	if err := json.Unmarshal(cp, &s); err != nil {
		return nil, fmt.Errorf("subenum: ResumeFrom is not a Checkpoint: %w", err)
	}
	if s.Version != checkpointVersion {
		return nil, fmt.Errorf("subenum: ResumeFrom has checkpoint version %d; this version reads %d", s.Version, checkpointVersion)
	}
	if s.Settings != settings {
		return nil, ErrCheckpointMismatch
	}
	return &s, nil
}

// replaySource hands a resumed scan the names a source gave the stopped
// one, so its candidates are the same and in the same order (#237, #609).
type replaySource struct {
	label string
	names []string
}

func (r replaySource) Name() string                                    { return r.label }
func (r replaySource) Names(context.Context, string) ([]string, error) { return r.names, nil }

// resumeSources returns cfg.Sources with each source the checkpoint holds
// names for replaced by them.
func resumeSources(sources []Source, saved map[string][]string) []Source {
	out := make([]Source, len(sources))
	for i, src := range sources {
		label := sourceLabel(src, i)
		if names, ok := saved[label]; ok {
			out[i] = replaySource{label: label, names: names}
		} else {
			out[i] = src
		}
	}
	return out
}

// sourceLabels names each of sources as Result.Sources does.
func sourceLabels(sources []Source) []string {
	labels := make([]string, len(sources))
	for i, src := range sources {
		labels[i] = sourceLabel(src, i)
	}
	return labels
}

// newCheckpoint is the Checkpoint of a main pass that stopped with done:
// its results, the passes' arithmetic as the CLI saves it, and the names
// each source gave.
func newCheckpoint(settings string, seed uint64, failed []string, domain, entries string, results []output.Result, sources map[string][]string, done scan.Event) Checkpoint {
	final := checkpoint.WithoutRepeat(done)
	t := checkpoint.Target{
		Domain: domain, RootDone: int(final.Stats.RootDone), Stats: final.Stats, Processed: final.Processed, Total: final.Total,
		Results: results, Pending: checkpoint.SavePending(final.Stats.Pending), Entries: entries, Sources: sources,
	}
	if t.Results == nil {
		t.Results = []output.Result{}
	}
	b, err := json.Marshal(savedScan{Version: checkpointVersion, Settings: settings, Seed: seed, Failed: failed, Target: t})
	if err != nil { // plain values: cannot fail
		panic(err)
	}
	return b
}

// restore sends the stopped scan's results again, records them in found
// and restored, and sets o to go on where the scan stopped, as the CLI's
// restoredTarget does (#73, #609). It returns the stopped part, whose counts
// the resumed part's are merged with.
func restore(ctx context.Context, out chan<- Event, o *scan.Options, t *checkpoint.Target, found *foundLog, restored map[string]bool) *checkpoint.Pass {
	names := make([]string, 0, len(t.Results))
	for _, r := range t.Results {
		e := translate(scan.Event{Kind: scan.EventResult, Result: r.Result})
		e.Result.Sources = slices.Clone(r.Sources)
		forward(ctx, out, e)
		if found != nil {
			found.names = append(found.names, r.Subdomain)
			found.records = append(found.records, r.Records)
		}
		restored[r.Subdomain] = true
		names = append(names, r.Subdomain)
	}
	pass := &checkpoint.Pass{RootDone: t.RootDone, Stats: t.Stats, Processed: t.Processed, Total: t.Total, Found: int64(len(t.Results)),
		Pending: slices.Clone(t.Pending)}
	o.ResumeFrom = t.RootDone
	// Names found before the stop still need their children (Recursive)
	// and their record targets (FollowRecords).
	o.ResumeParents = names
	if o.FollowRecords {
		o.ResumeFollow = checkpoint.RecordTargets(t.Results)
	}
	if o.RetryInconclusive {
		o.RetryPrior = pass.TakePending()
	}
	return pass
}

// passProcessed is how many names the stopped part tested; 0 without one.
func passProcessed(p *checkpoint.Pass) int64 {
	if p == nil {
		return 0
	}
	return p.Processed
}
