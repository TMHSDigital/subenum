// Package checkpoint holds how far a stopped scan of one target got, in the
// form the CLI's resume state file stores it (#73, #294), and the arithmetic
// that joins a stopped part and a resumed part into one scan's counts, so
// that every front end that can continue a scan does it the same way (#609).
package checkpoint

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// Target is one target's progress. The JSON keys are the CLI's resume state
// format, which TestResumeStateKeys pins.
type Target struct {
	Domain    string          `json:"domain"`
	Done      bool            `json:"done"`                // fully scanned before the interrupt
	RootDone  int             `json:"root_done"`           // wordlist entries settled, for the interrupted target
	MainDone  bool            `json:"main_done,omitempty"` // only the -permute pass was left; not scanned again (#358)
	Stats     scan.Stats      `json:"stats"`
	Processed int64           `json:"processed"`
	Total     int64           `json:"total"`
	Results   []output.Result `json:"results"`           // names found so far, re-emitted on resume
	Pending   []Pending       `json:"pending,omitempty"` // left for -retry-inconclusive (#315)
	// Entries is the sha256 of the target's normalized wordlist, so a
	// changed bundled list (a new binary) or -w file refuses to resume (#109).
	Entries string `json:"entries,omitempty"`
	// Permute is the -permute pass's progress, once it had started (#107).
	Permute *Pass `json:"permute,omitempty"`
	// CT holds the -ct names the interrupted run fetched, reused on resume
	// so the candidate list is the same (#130).
	CT        []string `json:"ct,omitempty"`
	CTFetched bool     `json:"ct_fetched,omitempty"`
	// Sources holds the names each passive source returned, by -sources
	// name, for every source whose lookup succeeded (#193). CT is also kept
	// in CT/CTFetched, as older runs wrote it.
	Sources map[string][]string `json:"sources,omitempty"`
	// AXFR holds the names an -axfr zone transfer gave, and AXFRServers the
	// name servers that allowed it, reused on resume like CT (#85).
	AXFR        []string `json:"axfr,omitempty"`
	AXFRServers []string `json:"axfr_servers,omitempty"`
	AXFRDone    bool     `json:"axfr_done,omitempty"`
	Denial      string   `json:"denial,omitempty"` // the zone's denial of existence, from -axfr (#234)
	// NSEC holds the names an -nsec-walk listed and NSECStop why it stopped
	// early or did not run, reused on resume like AXFR (#437).
	NSEC     []string `json:"nsec,omitempty"`
	NSECStop string   `json:"nsec_stop,omitempty"`
	// NSECResume is where a walk that a network failure ended can go on
	// from, and NSECLate the names resumed runs listed that way, which are
	// candidates after every other one (#482).
	NSECResume string   `json:"nsec_resume,omitempty"`
	NSECLate   []string `json:"nsec_late,omitempty"`
}

// SourceNames returns the names an interrupted run fetched from source, if
// it did. State files from before -sources keep CT names in CT/CTFetched.
func (t *Target) SourceNames(source string) ([]string, bool) {
	if t == nil {
		return nil, false
	}
	if names, ok := t.Sources[source]; ok {
		return names, true
	}
	if source == "ct" && t.CTFetched {
		return t.CT, true
	}
	return nil, false
}

// Pass is how far an interrupted scan pass got.
type Pass struct {
	RootDone  int        `json:"root_done"`
	Stats     scan.Stats `json:"stats"`
	Processed int64      `json:"processed"`
	Total     int64      `json:"total"`
	Found     int64      `json:"found"`
	Pending   []Pending  `json:"pending,omitempty"` // left for -retry-inconclusive (#315)
}

// Pending is a name whose lookup was inconclusive and that the stopped
// run's -retry-inconclusive pass did not get to, with its outcome
// ("timeout", "refused" or "error"), so the resumed run retries it (#315).
type Pending struct {
	Name    string `json:"name"`
	Outcome string `json:"outcome"`
}

// SavePending converts the engine's Stats.Pending for the state file.
func SavePending(pending []scan.Pending) []Pending {
	var out []Pending
	for _, p := range pending {
		out = append(out, Pending{Name: p.Name, Outcome: p.Outcome.String()})
	}
	return out
}

// RetryPrior converts saved names back for Config.RetryPrior.
func RetryPrior(saved []Pending) []scan.Pending {
	var out []scan.Pending
	for _, p := range saved {
		o := dns.OutcomeOther
		switch p.Outcome {
		case dns.OutcomeTimeout.String():
			o = dns.OutcomeTimeout
		case dns.OutcomeRefused.String():
			o = dns.OutcomeRefused
		}
		out = append(out, scan.Pending{Name: p.Name, Outcome: o})
	}
	return out
}

// TakePending returns the names a saved pass left for its retry pass, for
// the resumed pass, and takes them off the saved inconclusive list: the
// resumed pass lists the ones it still gets no answer for (#315). It
// returns nil when there are none.
func (p *Pass) TakePending() []scan.Pending {
	if len(p.Pending) == 0 {
		return nil
	}
	prior := RetryPrior(p.Pending)
	handed := make(map[string]bool, len(p.Pending))
	for _, it := range p.Pending {
		handed[it.Name] = true
	}
	p.Stats.Inconclusive = slices.DeleteFunc(slices.Clone(p.Stats.Inconclusive), func(name string) bool { return handed[name] })
	p.Pending = nil
	return prior
}

// NewPass records a pass's final event, less what resuming it repeats.
// A pass that finished has nothing past its RootDone and, as a -permute pass
// is not recursive, nothing below depth 1 either.
func NewPass(ev scan.Event) *Pass {
	ev = WithoutRepeat(ev)
	return &Pass{RootDone: int(ev.Stats.RootDone), Stats: ev.Stats, Processed: ev.Processed, Total: ev.Total, Found: ev.Found,
		Pending: SavePending(ev.Stats.Pending)}
}

// WithoutRepeat drops from a stopped pass's final event the lookups and
// exclusions the resumed pass does again (scan.Repeat), so the two parts,
// merged, count each name once (#341). Found names stay: the resumed pass
// finds them again and WithoutRefound takes them off its side, as before.
func WithoutRepeat(ev scan.Event) scan.Event {
	r, s := ev.Stats.Repeat, &ev.Stats
	s.NXDomain = max(s.NXDomain-r.NXDomain, 0)
	s.Timeout = max(s.Timeout-r.Timeout, 0)
	s.Refused = max(s.Refused-r.Refused, 0)
	s.Other = max(s.Other-r.Other, 0)
	s.WildcardFiltered = max(s.WildcardFiltered-r.WildcardFiltered, 0)
	s.Excluded = max(s.Excluded-r.Excluded, 0)
	// The resumed pass gates every found parent and queues every record
	// target again, so it counts their skips anew (#568).
	s.BranchesSkipped, s.FollowDropped = 0, 0
	ev.Processed = max(ev.Processed-(r.Processed-r.Found), 0)
	if len(r.Inconclusive) > 0 {
		s.Inconclusive = slices.DeleteFunc(slices.Clone(s.Inconclusive), func(name string) bool {
			_, repeated := slices.BinarySearch(r.Inconclusive, name)
			return repeated
		})
	}
	s.Repeat = scan.Repeat{}
	return ev
}

// Event is the saved pass as a final event, for a pass with nothing left.
func (p *Pass) Event() scan.Event {
	return scan.Event{Kind: scan.EventDone, Stats: p.Stats, Processed: p.Processed, Total: p.Total, Found: p.Found}
}

// Merge adds the saved part of a pass to the resumed part's final event.
func (p *Pass) Merge(ev scan.Event) scan.Event {
	ev.Stats = MergeStats(p.Stats, ev.Stats)
	ev.Processed += p.Processed
	ev.Found += p.Found
	ev.Total = max(ev.Total+p.Processed, p.Total)
	return ev
}

// Refound counts the restored names a resumed pass found again, and their
// flags, which the pass counted as it reported them (#156, #408).
type Refound struct {
	names, takeover, internal, partial int64
}

// Names is how many restored names the resumed pass found again.
func (c Refound) Names() int64 { return c.names }

// Add counts one result the resumed pass found again.
func (c *Refound) Add(r scan.Result) {
	c.names++
	if r.Takeover != "" {
		c.takeover++
	}
	if r.Internal != "" {
		c.internal++
	}
	if r.Partial {
		c.partial++
	}
}

// WithoutRefound drops from a resumed pass's final event the names it found
// again after restoring them from the state, with their takeover, internal
// and partial flags. The resume point repeats up to a worker pool's worth of
// lookups, and the saved pass already counts those names and flags, so
// merging would count them twice (#156, #408). The pool's PoolHits and
// Confirmed count lookups, repeated ones included, and are left as they are.
func WithoutRefound(ev scan.Event, n Refound) scan.Event {
	ev.Found = max(ev.Found-n.names, 0)
	ev.Processed = max(ev.Processed-n.names, 0)
	ev.Total = max(ev.Total-n.names, 0) // Merge adds the saved part's processed, which has them (#341)
	ev.Stats.Found = max(ev.Stats.Found-n.names, 0)
	ev.Stats.Takeover = max(ev.Stats.Takeover-n.takeover, 0)
	ev.Stats.Internal = max(ev.Stats.Internal-n.internal, 0)
	ev.Stats.Partial = max(ev.Stats.Partial-n.partial, 0)
	return ev
}

// MergeStats joins the saved part's Stats a and the resumed part's b.
func MergeStats(a, b scan.Stats) scan.Stats {
	// A part that ran out of -max-duration or was aborted left its remaining
	// candidates to the resumed part, so how that one ended is how the scan
	// ended, and the names the budget skipped are no longer skipped (#294).
	skipped := b.Skipped
	if !a.Expired {
		skipped += a.Skipped
	}
	a = a.AddCounts(b)
	a.Skipped = skipped
	if b.RateBackoffs > 0 || b.FinalRate > 0 {
		a.FinalRate = b.FinalRate // where the resumed run ended
	}
	a.Aborted = b.Aborted
	a.Expired = b.Expired
	a.Wildcard = a.Wildcard || b.Wildcard
	if len(b.Fingerprint) > 0 {
		a.Fingerprint = b.Fingerprint
	}
	a.RootDone = b.RootDone
	a.Repeat = b.Repeat   // the saved part had its own taken off (WithoutRepeat)
	a.Pending = b.Pending // the saved part handed its own over (TakePending)
	return a
}

// EntryDigest fingerprints a target's normalized wordlist.
func EntryDigest(entries []string) string {
	h := sha256.New()
	for _, e := range entries {
		_, _ = h.Write([]byte(e))
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// RecordTargets are the names the results' records point at (a CNAME
// target, an MX host) that are not results themselves, once each: what a
// resumed -follow-records pass queues again for the names restored (#432).
func RecordTargets(results []output.Result) []string {
	found := make(map[string]bool, len(results))
	for _, r := range results {
		found[strings.ToLower(r.Subdomain)] = true
	}
	var out []string
	for _, r := range results {
		for _, rec := range r.Records {
			if name, ok := dns.RecordTarget(rec); ok && !found[name] {
				found[name] = true // once
				out = append(out, name)
			}
		}
	}
	return out
}

// StateVersion is the resume state file's format, written by the CLI and the
// TUI and read by -resume.
const StateVersion = 1

// FileDigest fingerprints an input file for the resume state's inputs: ""
// for no file or standard input.
func FileDigest(path string) (string, error) {
	if path == "" || path == "-" {
		return "", nil
	}
	// Streamed: a large wordlist is not read whole at Ctrl+C or on resume
	// (#411). The digest is the same as hashing the whole file at once.
	f, err := os.Open(path) //nolint:gosec // the user's own input file
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
