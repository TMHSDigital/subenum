package scan

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// dispatcher owns candidate generation for one scan (#159): the expansion
// queue, the expanded and visited sets (loop and duplicate protection), the resume
// watermark, the -max-queries and -max-duration budgets, and the count of
// dispatched jobs not yet completed. Its methods are plain state changes,
// called only from run's goroutine (or a test), so they need no locking.
//
// Candidates are generated lazily. The queue holds expansions (a parent plus
// a cursor into Entries) rather than one job per name, so depth-1 names are
// built only as they are dispatched and a found parent costs one enqueue
// instead of len(Entries) (#49). Once a budget is reached the remaining
// candidates are counted, never built or recorded (#51).
type dispatcher struct {
	cfg Config
	n   int // len(cfg.Entries)

	// A recursive scan dedupes by parent: expanded holds every parent queued
	// for expansion, so one found twice (a resumed parent found again) is
	// expanded once. With single-label entries that is enough, since a name
	// then has one (entry, parent) pair. Only multi-label entries can reach
	// one name through two parents ("a.b" under the root, "a" under
	// "b.root"), and only then is visited, the set of generated candidates,
	// kept (#301). Even then it holds only the names one of those entries
	// begins (see collidable), not every candidate (#359). multi is the set
	// of multi-label entries. All three are nil for a non-recursive scan.
	expanded map[string]struct{}
	visited  map[string]struct{}
	multi    map[string]struct{}
	frontier []expansion
	// multiLabel is set when an entry holds more than one label ("dev.api"),
	// which countUnbuilt cannot place under an exclusion (#361).
	multiLabel bool
	head       int // first unconsumed expansion in frontier
	remaining  int // candidates not yet generated

	// Resume point: rootDone[i-start] is set once entry i is settled (looked
	// up, or skipped as a duplicate or out of scope); watermark is the first
	// index not yet settled.
	start     int
	rootDone  []bool
	watermark int

	admitted int // jobs handed out (or held) and counted in the total
	skipped  int // candidates a budget kept from being tested
	excluded int // candidates -exclude kept out of scope
	capped   bool
	expired  bool // the budget that capped admission was the deadline
	pending  int  // dispatched jobs not yet completed

	// rootOutcome is the scan's per-entry repeat codes from start on
	// (scanState.rootOutcome); the dispatcher marks the entries out of
	// scope, the workers the rest. Nil in tests that need no Stats.Repeat.
	rootOutcome []uint8

	// The lookup tables stopAdmitting's counters build from the entries and
	// the scope, kept for the parents found after the cap (#398). Nil until
	// first built.
	unbuilt    *unbuiltTables
	repeatWalk []int
	// repeatPrefixes are the entries repeatWalk indexes, by name.
	repeatPrefixes map[string]struct{}
	// rrepeatWalk is repeatWalk for RecursiveEntries (#403).
	rrepeatWalk []int

	// FollowRecords (#432): follows[fhead:] are the queued targets,
	// followSeen every target queued or skipped, and entrySet and deepSet
	// the entries at depth 1 and below, to tell candidates apart. All nil
	// until the first target arrives.
	follows           []string
	fhead             int
	followSeen        map[string]struct{}
	entrySet, deepSet entrySet
	maxDepth          int
	// followQueued counts the targets queued in all; past MaxFollowed the
	// rest are dropped and counted in followDropped.
	followQueued, followDropped int

	// First (#477): firsts are the root indexes to test before the rest,
	// fpos the next to admit, and firstDone those already admitted, which
	// the root expansion passes over when it reaches them.
	firsts    []int
	fpos      int
	firstDone map[int]struct{}
}

// MaxFollowed bounds the FollowRecords targets one scan queues: a zone
// whose every name points at a new one would otherwise keep a scan without
// -max-queries or -max-duration running without end, as MaxWalkSteps
// bounds an NSEC walk.
const MaxFollowed = 10_000

// unbuiltTables are countUnbuilt's tables: the first labels of the exact
// -exclude patterns below each parent, and each such label's index in the
// entries (-1 when no entry is that label).
type unbuiltTables struct {
	labels map[string][]string
	index  map[string]int
	// rindex is index for RecursiveEntries, the entries below depth 1
	// (#403); nil when the scan has none.
	rindex map[string]int
}

// indexFor returns the index table for the entries an expansion at depth
// tries.
func (t *unbuiltTables) indexFor(depth int) map[string]int {
	if depth > 1 && t.rindex != nil {
		return t.rindex
	}
	return t.index
}

// multiLabelEntries is the set of entries, from every list given, that hold
// more than one label, for a recursive scan that has any; nil otherwise.
func multiLabelEntries(recursive, multiLabel bool, lists ...[]string) map[string]struct{} {
	if !recursive || !multiLabel {
		return nil
	}
	multi := make(map[string]struct{})
	for _, entries := range lists {
		for _, e := range entries {
			if strings.Contains(e, ".") {
				multi[e] = struct{}{}
			}
		}
	}
	return multi
}

// collidable reports whether a candidate, named rel relative to the target,
// may be generated by two (entry, parent) pairs. A pair splits rel at a
// label boundary into an entry and the parent below it, so two pairs need
// two entries that are prefixes of rel, and the longer of them holds more
// than one label. A name no multi-label entry begins has one pair, and its
// parent is expanded once, so it is generated once without being recorded.
func (d *dispatcher) collidable(rel string) bool {
	for i := 0; i < len(rel); i++ {
		if rel[i] == '.' {
			if _, ok := d.multi[rel[:i]]; ok {
				return true
			}
		}
	}
	_, ok := d.multi[rel]
	return ok
}

// firstVisit reports whether the candidate entry.parent at depth is new, and
// records it when it could be generated again (#301, #359).
func (d *dispatcher) firstVisit(entry, name string, depth int) bool {
	if d.visited == nil {
		return true
	}
	// Key by the name relative to the root domain. For depth 1 that is the
	// entry itself, so no extra string is retained.
	key := entry
	if depth > 1 {
		key = name[:len(name)-len(d.cfg.Domain)-1]
	}
	if !d.collidable(key) {
		return true
	}
	if _, dup := d.visited[key]; dup {
		return false
	}
	d.visited[key] = struct{}{}
	return true
}

// hasMultiLabel reports whether any entry holds more than one label.
func hasMultiLabel(entries []string) bool {
	for _, e := range entries {
		if strings.Contains(e, ".") {
			return true
		}
	}
	return false
}

func newDispatcher(cfg Config, maxDepth int) *dispatcher {
	n := cfg.roots().len()
	start := min(max(cfg.ResumeFrom, 0), n)
	if !cfg.Recursive {
		cfg.RecursiveEntries = nil // never tried: no level below 1
	}
	multiLabel := hasMultiLabel(cfg.Entries) || hasMultiLabel(cfg.Extra) || hasMultiLabel(cfg.RecursiveEntries)
	d := &dispatcher{
		cfg: cfg,
		n:   n,
		// Entries are unique (every caller deduplicates them), so only a
		// recursive scan with multi-label entries, whose levels can reach
		// one name twice, needs to remember what it visited, and only the
		// names those entries begin. Without it a multi-million-entry list
		// skips a map as large as the list (#248), and a recursive scan one
		// that grows with every candidate (#301, #359).
		multi:      multiLabelEntries(cfg.Recursive, multiLabel, cfg.Entries, cfg.Extra, cfg.RecursiveEntries),
		multiLabel: multiLabel,
		frontier:   []expansion{{parent: cfg.Domain, depth: 1, next: start}},
		remaining:  n - start,
		start:      start,
		rootDone:   make([]bool, n-start),
		watermark:  start,
		maxDepth:   maxDepth,
	}
	if d.multi != nil {
		d.visited = make(map[string]struct{})
	}
	for _, i := range cfg.First {
		if i >= start && i < n {
			d.firsts = append(d.firsts, i)
		}
	}
	if len(d.firsts) > 0 {
		d.firstDone = make(map[int]struct{}, len(d.firsts))
	}
	// Resumed recursive scans re-expand the names found before the
	// interrupt, whose children may not all have been tested (#73). Run
	// passes only the ones a live scan would expand (see gateResumeParents).
	if cfg.Recursive {
		if d.cfg.resumeDepth == nil {
			d.cfg.resumeDepth = resumeDepths(cfg)
		}
		d.expanded = make(map[string]struct{})
		for _, p := range cfg.ResumeParents {
			if name, depth, ok := resumeParent(d.cfg, p, maxDepth); ok && d.markExpanded(name) {
				d.frontier = append(d.frontier, expansion{parent: name, depth: depth + 1})
				d.remaining += d.cfg.entriesAt(depth + 1).len()
			}
		}
	}
	// A resumed FollowRecords scan queues again the targets the names found
	// before the interrupt point at (#432).
	if cfg.FollowRecords && len(cfg.ResumeFollow) > 0 {
		var targets []string
		for _, name := range cfg.ResumeFollow {
			name = strings.ToLower(strings.TrimSuffix(name, "."))
			if strings.HasSuffix(name, "."+cfg.Domain) && !cfg.scope.excluded(name) {
				targets = append(targets, name)
			}
		}
		d.follow(targets)
	}
	return d
}

// markExpanded records parent as queued for expansion and reports whether it
// was new. A non-recursive scan never expands, so it keeps no record.
func (d *dispatcher) markExpanded(parent string) bool {
	if d.expanded == nil {
		return true
	}
	if _, dup := d.expanded[parent]; dup {
		return false
	}
	d.expanded[parent] = struct{}{}
	return true
}

// resumeParent normalizes a name found before an interrupt and reports its
// depth below the target and whether a resumed scan may expand it: it must
// lie under the target and above the depth limit. The depth is the recursion
// level resumeDepths found; a name it could not place keeps its label count.
func resumeParent(cfg Config, p string, maxDepth int) (name string, depth int, ok bool) {
	name = strings.ToLower(strings.TrimSuffix(p, "."))
	if !strings.HasSuffix(name, "."+cfg.Domain) {
		return name, 0, false
	}
	depth, known := cfg.resumeDepth[name]
	if !known {
		depth = strings.Count(name, ".") - strings.Count(cfg.Domain, ".")
	}
	return name, depth, depth >= 1 && depth < maxDepth
}

// resumeDepths finds the recursion level of each resumed parent, by name
// (#315). A live scan's level is not the label count: an entry may hold
// several labels ("dev.api"), and every entry is level 1. A parent is level
// 1 when its name relative to the target is an entry, else one more than the
// lowest level of a resumed parent it is an entry under, which is the level
// a live scan, breadth first, reaches it at. Only the prefixes of the
// parents are looked up in Entries, so no set as large as the wordlist is
// built.
func resumeDepths(cfg Config) map[string]int {
	if !cfg.Recursive || len(cfg.ResumeParents) == 0 {
		return nil
	}
	suffix := "." + cfg.Domain
	parents := map[string]bool{} // relative to the target
	isEntry := map[string]bool{} // every way to split a parent, entry first
	for _, p := range cfg.ResumeParents {
		rel, ok := strings.CutSuffix(strings.ToLower(strings.TrimSuffix(p, ".")), suffix)
		if !ok || rel == "" {
			continue
		}
		parents[rel] = true
		isEntry[rel] = false
		for i := range len(rel) {
			if rel[i] == '.' {
				isEntry[rel[:i]] = false
			}
		}
	}
	// isDeep holds the same prefixes for the entries tried below depth 1,
	// when they are a list of their own (#403).
	isDeep := isEntry
	if cfg.RecursiveEntries != nil {
		isDeep = maps.Clone(isEntry)
		for _, e := range cfg.RecursiveEntries {
			if _, ok := isDeep[e]; ok {
				isDeep[e] = true
			}
		}
	}
	for _, e := range cfg.roots().all() {
		if _, ok := isEntry[e]; ok {
			isEntry[e] = true
		}
	}
	level := make(map[string]int, len(parents)) // 0: no way to reach it
	var find func(rel string) int
	find = func(rel string) int {
		if d, ok := level[rel]; ok {
			return d
		}
		best := 0
		if isEntry[rel] {
			best = 1
		}
		for i := 0; i < len(rel) && best != 1; i++ {
			if rel[i] != '.' || !isDeep[rel[:i]] || !parents[rel[i+1:]] {
				continue
			}
			if d := find(rel[i+1:]); d > 0 && (best == 0 || d+1 < best) {
				best = d + 1
			}
		}
		level[rel] = best
		return best
	}
	depths := make(map[string]int, len(parents))
	for rel := range parents {
		if d := find(rel); d > 0 {
			depths[rel+suffix] = d
		}
	}
	return depths
}

// settle marks wordlist entry i as done and advances the resume watermark.
// i is -1 for jobs below depth 1, which do not affect it.
func (d *dispatcher) settle(i int) {
	if i < d.start {
		return
	}
	d.rootDone[i-d.start] = true
	for d.watermark < d.n && d.rootDone[d.watermark-d.start] {
		d.watermark++
	}
}

// stopAdmitting ends admission for a budget: every candidate not yet
// generated, and every child a later find would add, is skipped. Candidates
// that -exclude, or a recursive scan's visited set, would have kept out are
// counted as they would have been, not as skipped, so a budget that ran out
// only past them still leaves the verdict complete (#238). Without
// exclusions a cap stays O(1), and with them no candidate is built (see
// countUnbuilt). Multi-label entries with exclusions need every remaining
// candidate walked: countUnbuilt cannot place them under a pattern (#361),
// and a visited set must drop the names generated twice (#301), so each
// walked name that could repeat joins it and is counted once. Without
// exclusions only the entries that can begin a repeat are walked (#365).
func (d *dispatcher) stopAdmitting() {
	// Queued FollowRecords targets are in scope (excluded ones are never
	// queued), so each is skipped (#432).
	if n := len(d.follows) - d.fhead; n > 0 {
		d.skipped += n
		d.remaining -= n
	}
	d.follows, d.fhead = nil, 0
	// A candidate still to be generated that was already tested, or counted
	// as skipped, as a FollowRecords target is not one more name left
	// untested: next would pass over it (#536).
	switch {
	case d.visited == nil && d.cfg.scope.empty():
		d.skipped += d.remaining - d.followedAhead(nil)
	case !d.multiLabel:
		d.countUnbuilt()
		d.skipped -= d.followedAhead(nil) + d.firstsAhead()
	case d.cfg.scope.empty():
		d.countUnbuiltRepeats()
		// The entries that can begin a repeat were checked one by one.
		d.skipped -= d.followedAhead(d.repeatPrefixes) + d.firstsAhead()
	default:
		for _, e := range d.frontier[d.head:] {
			entries := d.cfg.entriesAt(e.depth)
			for i := e.next; i < entries.len(); i++ {
				if _, done := d.firstDone[i]; done && e.depth == 1 {
					continue // tested first (#477)
				}
				entry := entries.at(i)
				name := entry + "." + e.parent
				if !d.firstVisit(entry, name, e.depth) || d.followed(name, e.depth) {
					continue
				}
				if d.cfg.scope.excluded(name) {
					d.excluded++
				} else {
					d.skipped++
				}
			}
		}
	}
	d.remaining = 0
	d.capped = true
	d.frontier, d.head = nil, 0
}

// firstsAhead counts the First candidates admitted already that the root
// expansion has yet to reach: a count of the entries left would take them
// as untested (#477). The CLI leaves names -exclude rules out of First, so
// each was in scope.
func (d *dispatcher) firstsAhead() int {
	if len(d.firstDone) == 0 {
		return 0
	}
	for _, e := range d.frontier[d.head:] {
		if e.depth != 1 {
			continue
		}
		n := 0
		for i := range d.firstDone {
			if i >= e.next {
				n++
			}
		}
		return n
	}
	return 0
}

// followed reports whether name, a candidate at depth, was already taken as
// a FollowRecords target: tested, or counted as skipped. Only candidates
// below the root can be; a root entry is never a target.
func (d *dispatcher) followed(name string, depth int) bool {
	if depth <= 1 || d.followSeen == nil {
		return false
	}
	_, ok := d.followSeen[name]
	return ok
}

// followedAhead counts the candidates the queued expansions have yet to
// generate that are FollowRecords targets already (see followed), leaving
// out those whose entry is in except, which the caller checked itself. The
// targets are few, so each is matched against the queued parents; no
// candidate is built.
func (d *dispatcher) followedAhead(except map[string]struct{}) int {
	if len(d.followSeen) == 0 {
		return 0
	}
	queued := make(map[string]*expansion)
	for i := d.head; i < len(d.frontier); i++ {
		if e := &d.frontier[i]; e.depth > 1 {
			queued[e.parent] = e
		}
	}
	if len(queued) == 0 {
		return 0
	}
	n := 0
	for name := range d.followSeen {
		for i := 0; i < len(name); i++ {
			if name[i] != '.' {
				continue
			}
			e, ok := queued[name[i+1:]]
			if !ok {
				continue
			}
			entry := name[:i]
			if !d.deepSet.has(entry) {
				continue
			}
			if _, checked := except[entry]; checked {
				continue
			}
			// An expansion under way has generated its first entries.
			entries := d.cfg.entriesAt(e.depth)
			generated := false
			for j := 0; j < e.next && !generated; j++ {
				generated = entries.at(j) == entry
			}
			if !generated {
				n++
			}
		}
	}
	return n
}

// countUnbuilt splits the candidates not yet generated into excluded and
// skipped without building them, for a scan whose entries are all single
// labels. An expansion whose parent's subtree is excluded
// is excluded whole. Otherwise only an exact pattern can exclude a child,
// and only the child made of its first label under its parent, so one pass
// over the entries finds where those labels sit, and each expansion then
// checks the patterns directly below its parent against its cursor.
func (d *dispatcher) countUnbuilt() {
	s := d.cfg.scope
	// The tables depend only on the entries and the scope, so they are built
	// once: a parent found after the cap calls this again (#394), and each
	// call must not cost a pass over the wordlist (#398).
	if d.unbuilt == nil {
		t := &unbuiltTables{labels: make(map[string][]string), index: make(map[string]int)}
		for pattern := range s.exact {
			if label, parent, ok := strings.Cut(pattern, "."); ok {
				t.labels[parent] = append(t.labels[parent], label)
				t.index[label] = -1
			}
		}
		if d.cfg.RecursiveEntries != nil {
			t.rindex = maps.Clone(t.index)
			placeLabels(t.rindex, d.cfg.entriesAt(2))
		}
		placeLabels(t.index, d.cfg.roots())
		d.unbuilt = t
	}
	labels := d.unbuilt.labels
	for _, e := range d.frontier[d.head:] {
		index := d.unbuilt.indexFor(e.depth)
		left := d.cfg.entriesAt(e.depth).len() - e.next
		if s.subtreeExcluded(e.parent) {
			d.excluded += left
			continue
		}
		out := 0
		for _, label := range labels[e.parent] {
			if index[label] >= e.next {
				out++
			}
		}
		d.excluded += out
		d.skipped += left - out
	}
}

// placeLabels sets each label of index that is an entry to its position in
// entries.
func placeLabels(index map[string]int, entries entryList) {
	if len(index) == 0 {
		return
	}
	for i, entry := range entries.all() {
		if _, ok := index[entry]; ok {
			index[entry] = i
		}
	}
}

// countUnbuiltRepeats counts the candidates not yet generated as skipped, for
// a recursive scan with multi-label entries and no exclusions, dropping the
// names its visited set says are repeats (#365). Only a name some multi-label
// entry begins can repeat (see collidable), and such a name's entry is either
// that multi-label entry, or a label prefix of it ("a" of "a.b") with the
// rest of it starting the parent. So only the entries that are a multi-label
// entry or a label prefix of one are walked, per queued expansion, and the
// rest are counted without being built.
func (d *dispatcher) countUnbuiltRepeats() {
	// Built once, like countUnbuilt's tables (#398).
	if d.repeatWalk == nil {
		prefixes := make(map[string]struct{})
		for m := range d.multi {
			prefixes[m] = struct{}{}
			for i := 0; i < len(m); i++ {
				if m[i] == '.' {
					prefixes[m[:i]] = struct{}{}
				}
			}
		}
		d.repeatPrefixes = prefixes
		d.repeatWalk = prefixWalk(prefixes, d.cfg.roots())
		if d.cfg.RecursiveEntries != nil {
			d.rrepeatWalk = prefixWalk(prefixes, d.cfg.entriesAt(2))
		}
	}
	for _, e := range d.frontier[d.head:] {
		entries, walk := d.cfg.entriesAt(e.depth), d.repeatWalk
		if e.depth > 1 && d.cfg.RecursiveEntries != nil {
			walk = d.rrepeatWalk
		}
		repeats := 0
		first, _ := slices.BinarySearch(walk, e.next)
		for _, i := range walk[first:] {
			if _, done := d.firstDone[i]; done && e.depth == 1 {
				continue // tested first: firstsAhead takes it off (#477, #574)
			}
			entry := entries.at(i)
			if name := entry + "." + e.parent; !d.firstVisit(entry, name, e.depth) || d.followed(name, e.depth) {
				repeats++
			}
		}
		d.skipped += entries.len() - e.next - repeats
	}
}

// prefixWalk returns the indexes of the entries in prefixes, ascending;
// non-nil, so a built walk is told apart from none.
func prefixWalk(prefixes map[string]struct{}, entries entryList) []int {
	walk := []int{}
	for i, entry := range entries.all() {
		if _, ok := prefixes[entry]; ok {
			walk = append(walk, i)
		}
	}
	return walk
}

// total is the progress total: jobs admitted plus candidates not yet
// generated, at most -max-queries.
func (d *dispatcher) total() int64 {
	t := d.admitted + d.remaining
	if d.cfg.MaxQueries > 0 && t > d.cfg.MaxQueries {
		t = d.cfg.MaxQueries
	}
	return int64(t)
}

// next generates the next admissible job, if any. FollowRecords targets go
// first: a found name's records point at them (#432).
func (d *dispatcher) next() (job, bool) {
	if d.fhead < len(d.follows) {
		if d.cfg.pastDeadline() {
			d.expired = true
			d.stopAdmitting()
			return job{}, false
		}
		if d.cfg.MaxQueries > 0 && d.admitted >= d.cfg.MaxQueries {
			d.stopAdmitting()
			return job{}, false
		}
		name, _ := d.nextFollowed()
		d.admitted++
		return job{domain: name, depth: d.followedDepth(name), root: -1, followed: true}, true
	}
	for d.fpos < len(d.firsts) {
		if d.cfg.pastDeadline() {
			d.expired = true
			d.stopAdmitting()
			return job{}, false
		}
		if d.cfg.MaxQueries > 0 && d.admitted >= d.cfg.MaxQueries {
			d.stopAdmitting()
			return job{}, false
		}
		i := d.firsts[d.fpos]
		d.fpos++
		if _, dup := d.firstDone[i]; dup {
			continue
		}
		d.firstDone[i] = struct{}{}
		d.remaining--
		entry := d.cfg.roots().at(i)
		name := entry + "." + d.cfg.Domain
		if !d.firstVisit(entry, name, 1) {
			d.settle(i)
			continue
		}
		d.admitted++
		return job{domain: name, depth: 1, root: i}, true
	}
	for d.head < len(d.frontier) {
		e := &d.frontier[d.head]
		entries := d.cfg.entriesAt(e.depth)
		if e.next == entries.len() {
			d.head++
			// Compact only once the consumed prefix is at least half the
			// slice, so each element is copied O(1) times.
			if d.head == len(d.frontier) {
				d.frontier, d.head = d.frontier[:0], 0
			} else if d.head*2 >= len(d.frontier) {
				d.frontier, d.head = append(d.frontier[:0], d.frontier[d.head:]...), 0
			}
			continue
		}
		if d.cfg.pastDeadline() {
			d.expired = true
			d.stopAdmitting()
			return job{}, false
		}
		if d.cfg.MaxQueries > 0 && d.admitted >= d.cfg.MaxQueries {
			d.stopAdmitting()
			return job{}, false
		}
		entry := entries.at(e.next)
		e.next++
		if e.depth == 1 && d.firstDone != nil {
			if _, done := d.firstDone[e.next-1]; done {
				continue // tested first (#477)
			}
		}
		d.remaining--
		name := entry + "." + e.parent
		root := -1
		if e.depth == 1 {
			root = e.next - 1
		}
		if !d.firstVisit(entry, name, e.depth) {
			d.settle(root)
			continue
		}
		if e.depth > 1 && d.followSeen != nil {
			// Already tested, or queued, as a FollowRecords target (#432).
			if _, ok := d.followSeen[name]; ok {
				continue
			}
		}
		if d.cfg.scope.excluded(name) {
			d.excluded++
			if root >= 0 && d.rootOutcome != nil {
				d.rootOutcome[root-d.start] = repeatExcluded
			}
			d.settle(root)
			continue
		}
		d.admitted++
		return job{domain: name, depth: e.depth, root: root}, true
	}
	return job{}, false
}

// expand queues the children of a found parent, unless a budget has stopped
// admission or every child would be out of scope; then they are only counted.
// A parent already queued (a resumed one found again) adds nothing.
func (d *dispatcher) expand(parent job) {
	if !d.markExpanded(parent.domain) {
		return
	}
	children := d.cfg.entriesAt(parent.depth + 1).len()
	switch {
	// An excluded subtree is excluded whether or not a budget has run out,
	// as countUnbuilt counts it, so it cannot lower the verdict (#238).
	case d.cfg.scope.subtreeExcluded(parent.domain):
		d.excluded += children
	case d.capped:
		// A parent found after the budget stopped admission: queue it and
		// stop admission again, so its children are counted as the queued
		// remainder is (#393): children -exclude rules out are excluded,
		// not skipped, and children the visited set would drop are not
		// counted twice.
		d.frontier = append(d.frontier, expansion{parent: parent.domain, depth: parent.depth + 1})
		d.remaining += children
		d.stopAdmitting()
	default:
		d.frontier = append(d.frontier, expansion{parent: parent.domain, depth: parent.depth + 1})
		d.remaining += children
	}
}

// expire applies the deadline when its timer fires (#190). held is how many
// jobs were admitted but not yet handed to a worker; they are skipped, even
// when -max-queries stopped admission first, so tested plus skipped still
// adds up to every candidate (#317).
func (d *dispatcher) expire(held int) {
	d.admitted -= held
	d.skipped += held
	if held > 0 {
		d.expired = true
	}
	if d.capped {
		return
	}
	d.expired = true
	d.stopAdmitting()
}

// maxChunk caps how many jobs a worker takes at once (#184).
const maxChunk = 8

// nextChunk admits up to one job per worker's share of what is left, at
// most maxChunk: handing jobs out in chunks cuts the channel traffic per
// job, and sizing the chunk by what is left keeps a short wordlist spread
// over every worker.
func (d *dispatcher) nextChunk(workers int) []job {
	size := min(maxChunk, max(1, d.remaining/max(1, workers)))
	var chunk []job
	for len(chunk) < size {
		j, ok := d.next()
		if !ok {
			break
		}
		chunk = append(chunk, j)
	}
	return chunk
}

// complete records a worker's report on a dispatched job.
func (d *dispatcher) complete(c completion) {
	d.pending--
	if c.skipped {
		// Taken after the deadline and never looked up: the time budget
		// skipped it, even when -max-queries had already stopped admission.
		d.skipped++
		d.admitted--
		d.expired = true
		if !d.capped {
			d.stopAdmitting()
		}
	}
	if c.finished {
		d.settle(c.root)
	}
}

// completeAll records one worker's report on a chunk.
func (d *dispatcher) completeAll(batch []completion) {
	for _, c := range batch {
		d.complete(c)
	}
}

// finish stores the dispatcher's counts in stats and announces skipped
// candidates. A deadline that left nothing untested changed nothing, so it
// does not mark the scan expired.
func (d *dispatcher) finish(ctx context.Context, stats *counters, events chan<- Event) {
	stats.skipped.Store(int64(d.skipped))
	stats.rootDone.Store(int64(d.watermark))
	stats.excluded.Store(int64(d.excluded))
	stats.followDropped.Store(int64(d.followDropped))
	d.expired = d.expired && d.skipped > 0
	stats.expired.Store(d.expired)
	if d.followDropped > 0 {
		msg := fmt.Sprintf("stopped following record targets after %d names; %d more were not looked up", MaxFollowed, d.followDropped)
		select {
		case events <- Event{Kind: EventNotice, Notice: NoticeSkip, Message: msg}:
		case <-ctx.Done():
		}
	}
	if d.skipped == 0 {
		return
	}
	msg := fmt.Sprintf("query cap reached ({max_queries} %d); skipped %d additional jobs", d.cfg.MaxQueries, d.skipped)
	switch {
	case d.expired && d.admitted == 0:
		msg = fmt.Sprintf("time budget reached ({max_duration}) before any name was tested; skipped %d jobs. Raise {max_duration}", d.skipped)
	case d.expired:
		msg = fmt.Sprintf("time budget reached ({max_duration}); skipped %d additional jobs", d.skipped)
	}
	select {
	case events <- Event{Kind: EventNotice, Notice: NoticeCap, Message: msg}:
	case <-ctx.Done():
	}
}

// handoff is what workers send the dispatcher: found parents to expand,
// FollowRecords targets to queue (#432), and completed jobs.
type handoff struct {
	enqueue   <-chan job
	follow    <-chan []string
	completed <-chan []completion
}

// follow queues the FollowRecords targets of a found name (#432): each name
// once, and none that the scan already has as a candidate. After a budget
// stopped admission they are counted as skipped.
func (d *dispatcher) follow(names []string) {
	if d.followSeen == nil {
		d.followSeen = make(map[string]struct{})
		d.entrySet = newEntrySet(d.cfg.roots())
		d.deepSet = d.entrySet
		if d.cfg.RecursiveEntries != nil {
			d.deepSet = newEntrySet(d.cfg.entriesAt(2))
		}
	}
	for _, name := range names {
		if _, dup := d.followSeen[name]; dup || d.isCandidate(name) {
			continue
		}
		d.followSeen[name] = struct{}{}
		if d.capped {
			d.skipped++
			continue
		}
		if d.followQueued >= MaxFollowed {
			d.followDropped++
			continue
		}
		d.followQueued++
		d.follows = append(d.follows, name)
		d.remaining++
	}
}

// followedDepth is the depth a FollowRecords target is tested at. Most are
// tested at the depth limit, so they are never expanded. One that is a
// recursion candidate under a parent not found yet (a -recursive entry at
// its natural depth, below the limit) gets that depth and is expanded like
// that candidate: when the parent is found later, the candidate is dropped
// as already tested, and its subtree would otherwise never be enumerated
// (#481).
func (d *dispatcher) followedDepth(name string) int {
	limit := max(d.maxDepth, 1)
	rel, ok := strings.CutSuffix(name, "."+d.cfg.Domain)
	if !ok {
		return limit
	}
	depth := strings.Count(rel, ".") + 1
	if depth < 2 || depth >= limit {
		return limit
	}
	label, _, _ := strings.Cut(rel, ".")
	if !d.deepSet.has(label) {
		return limit
	}
	return depth
}

// isCandidate reports whether the scan tests name anyway: as a wordlist
// entry under the target, or as an entry under a parent queued for
// expansion.
func (d *dispatcher) isCandidate(name string) bool {
	rel, ok := strings.CutSuffix(name, "."+d.cfg.Domain)
	if !ok {
		return false
	}
	if d.entrySet.has(rel) {
		return true
	}
	for i := 0; i < len(rel); i++ {
		if rel[i] != '.' {
			continue
		}
		if _, queued := d.expanded[rel[i+1:]+"."+d.cfg.Domain]; queued {
			if d.deepSet.has(rel[:i]) {
				return true
			}
		}
	}
	return false
}

// nextFollowed takes the next queued FollowRecords target, if any.
func (d *dispatcher) nextFollowed() (string, bool) {
	if d.fhead == len(d.follows) {
		return "", false
	}
	name := d.follows[d.fhead]
	d.fhead++
	if d.fhead == len(d.follows) {
		d.follows, d.fhead = d.follows[:0], 0
	}
	d.remaining--
	return name, true
}

// run hands jobs to workers, in chunks (see nextChunk), until no candidate
// is left and every dispatched job has completed, or ctx is cancelled; then
// it closes jobs. Workers send found parents on enqueue (before reporting on
// completed), and run expands them. total receives the progress total as it
// changes.
func (d *dispatcher) run(ctx context.Context, workers int, jobs chan<- []job, in handoff,
	total *atomic.Int64, stats *counters, events chan<- Event) {
	enqueue, completed := in.enqueue, in.completed
	defer close(jobs)
	// The deadline timer wakes the dispatcher while it waits on a busy
	// worker pool, so the budget holds even if no job completes (#190).
	var deadline <-chan time.Time
	if !d.cfg.Deadline.IsZero() {
		timer := time.NewTimer(time.Until(d.cfg.Deadline))
		defer timer.Stop()
		deadline = timer.C
	}
	publish := func() { total.Store(d.total()) }

	var ready []job
	for {
		if len(ready) == 0 {
			ready = d.nextChunk(workers)
			publish()
		}
		if len(ready) == 0 && d.pending == 0 {
			d.finish(ctx, stats, events)
			return
		}
		var out chan<- []job
		if len(ready) > 0 {
			out = jobs
		}
		select {
		case <-ctx.Done():
			// Count the reports already buffered, so an interrupt keeps
			// the resume point as far as the finished jobs allow.
			for drained := false; !drained; {
				select {
				case batch := <-completed:
					d.completeAll(batch)
				default:
					drained = true
				}
			}
			d.finish(ctx, stats, events)
			return
		case parent := <-enqueue:
			d.expand(parent)
			publish()
		case names := <-in.follow:
			d.follow(names)
			publish()
		case out <- ready:
			d.pending += len(ready)
			ready = nil
		case <-deadline:
			deadline = nil
			d.expire(len(ready))
			ready = nil
			publish()
		case batch := <-completed:
			d.completeAll(batch)
			publish()
		}
	}
}
