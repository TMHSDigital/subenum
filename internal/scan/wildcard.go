package scan

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/TMHSDigital/subenum/internal/dns"
)

// WildcardCheck is the outcome of a conclusive wildcard check of a scan's
// root: whether it is a wildcard zone, and the fingerprint of its wildcard
// answers when it ended (the probes' answers and any near misses the scan
// added). A later pass of the same target reuses it through
// Config.WildcardCheck instead of probing again (#464).
type WildcardCheck struct {
	Wildcard    bool
	Fingerprint []dns.Record
}

// checkWildcardRoot fingerprints the scan's root, or reuses the check an
// earlier pass made of it (Config.WildcardCheck) without sending a query.
func checkWildcardRoot(ctx context.Context, cfg *Config) (isWildcard bool, probed []dns.Record, err error) {
	if prior := cfg.WildcardCheck; prior != nil {
		return prior.Wildcard, prior.Fingerprint, nil
	}
	return cfg.lookup(nil).FingerprintWildcard(ctx, cfg.Domain)
}

type wildcardCache struct {
	mu    sync.Mutex
	known map[string]bool
}

func (c *wildcardCache) isWildcard(ctx context.Context, cfg Config, parent string) (bool, error) {
	c.mu.Lock()
	if v, ok := c.known[parent]; ok {
		c.mu.Unlock()
		return v, nil
	}
	c.mu.Unlock()

	is, _, err := cfg.lookup(nil).CheckWildcard(ctx, parent)
	if err != nil {
		return false, err // never cache an inconclusive check
	}
	c.mu.Lock()
	if c.known == nil {
		c.known = make(map[string]bool)
	}
	c.known[parent] = is
	c.mu.Unlock()
	return is, nil
}

// maxFingerprint is the most records a scan's wildcard fingerprint holds.
// A wildcard served from a rotating pool shows tens of answers; one that
// gives every name fresh ones would grow it with every near miss, so once
// it is full the near misses are no longer probed.
const maxFingerprint = 4096

// maxNearMissProbes is the most near-miss probes one scan sends; with
// MaxQueries set, the fewer of the two. They are not candidate names, so
// they are counted apart from the names tested, as the takeover hint's
// target lookups are.
const maxNearMissProbes = 1024

// fingerprint is the root wildcard's known answers. A result whose records
// all appear in it is a wildcard answer. Near-miss results grow it with fresh
// probes (see isWildcardAnswer), so it is shared by the workers and locked.
type fingerprint struct {
	mu  sync.RWMutex
	set map[string]struct{}
	// full is set once a record was left out because the set held
	// maxFingerprint.
	full bool
	// probes counts the near-miss probes sent, up to probeLimit, which
	// limitIsMaxQueries says is the scan's MaxQueries.
	probes, probeLimit int
	limitIsMaxQueries  bool
	// stopped, when set, is told once why near-miss probing stopped.
	stopped func(why string)
	once    sync.Once
}

func newFingerprint(recs []dns.Record) *fingerprint {
	f := &fingerprint{set: make(map[string]struct{}, min(len(recs), maxFingerprint)), probeLimit: maxNearMissProbes}
	f.add(recs)
	return f
}

// add adds recs to the fingerprint, up to maxFingerprint records in all.
func (f *fingerprint) add(recs []dns.Record) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range recs {
		k := dns.RecordKey(r)
		if _, ok := f.set[k]; ok {
			continue
		}
		if len(f.set) >= maxFingerprint {
			f.full = true
			return
		}
		f.set[k] = struct{}{}
	}
}

// takeProbe reports whether one more near-miss probe may be sent, and
// counts it. Once the fingerprint is full or the probes are spent it says
// no, and tells stopped why, once.
func (f *fingerprint) takeProbe() bool {
	f.mu.Lock()
	var why string
	switch {
	case f.full:
		why = fmt.Sprintf("its fingerprint holds %d records, the most a scan keeps", maxFingerprint)
	case f.probes >= f.probeLimit && f.limitIsMaxQueries:
		why = fmt.Sprintf("{max_queries} %d near-miss probes reached", f.probeLimit)
	case f.probes >= f.probeLimit:
		why = fmt.Sprintf("%d near-miss probes were sent, the most one scan sends", f.probeLimit)
	default:
		f.probes++
		f.mu.Unlock()
		return true
	}
	stopped := f.stopped
	f.mu.Unlock()
	if stopped != nil {
		f.once.Do(func() { stopped(why) })
	}
	return false
}

// records returns the fingerprint's records in a stable order.
func (f *fingerprint) records() []dns.Record {
	f.mu.RLock()
	keys := make([]string, 0, len(f.set))
	for k := range f.set {
		keys = append(keys, k)
	}
	f.mu.RUnlock()
	sort.Strings(keys)
	out := make([]dns.Record, 0, len(keys))
	for _, k := range keys {
		typ, val, _ := strings.Cut(k, "\x00")
		out = append(out, dns.Record{Type: typ, Value: val})
	}
	return out
}

// match reports whether every record of got is a known wildcard answer
// (covered) and whether at least one is (overlaps). An empty fingerprint or
// result never matches.
func (f *fingerprint) match(got []dns.Record) (covered, overlaps bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if len(f.set) == 0 || len(got) == 0 {
		return false, false
	}
	covered = true
	for _, r := range got {
		if _, ok := f.set[dns.RecordKey(r)]; ok {
			overlaps = true
		} else {
			covered = false
		}
	}
	return covered, overlaps
}

// nearMissProbes is how many fresh random labels re-validate a result that
// shares some but not all records with the wildcard fingerprint (#48).
const nearMissProbes = 2

// isWildcardAnswer reports whether records are a wildcard answer for name. A
// result that only partly matches the fingerprint is a near miss, typical of
// a wildcard served from a rotating pool: fresh random labels under the same
// parent are probed, their answers join the fingerprint, and the result is
// checked again. Results that share nothing with the fingerprint (real names)
// cost no extra queries. Once the fingerprint is full or the scan's
// near-miss probes are spent, a near miss is reported as found, unfiltered.
func isWildcardAnswer(ctx context.Context, cfg Config, fp *fingerprint, name string, records []dns.Record) bool {
	covered, overlaps := fp.match(records)
	if covered || !overlaps || !cfg.live() {
		return covered
	}
	parent := name
	if i := strings.IndexByte(name, '.'); i >= 0 {
		parent = name[i+1:]
	}
	for i := 0; i < nearMissProbes; i++ {
		if !fp.takeProbe() {
			return false
		}
		recs, _ := cfg.resolve(ctx, dns.RandomLabel()+"."+parent, nil)
		fp.add(recs)
		if covered, _ = fp.match(records); covered {
			return true
		}
	}
	return false
}
