package candidates

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// TestSet covers #248's shared set: names from several sources are added
// once, after the wordlist, and the caller's -seeds map is never written to.
func TestSet(t *testing.T) {
	shared := map[string]struct{}{"seed.example.com": {}}
	c := New("example.com", []string{"www", "mail"}, shared)
	if n := c.Add("ct", nil); n != 0 || len(c.Seeds()) != 1 {
		t.Fatalf("no names: added %d, seeds %v", n, c.Seeds())
	}
	if got := c.SourcesOf("www.example.com"); !slices.Equal(got, []string{"wordlist"}) {
		t.Errorf("no source names: sources = %v, want wordlist", got)
	}
	if n := c.Add("wayback", []string{"api", "www", "bad name!"}); n != 1 {
		t.Errorf("first source added %d, want 1 (api)", n)
	}
	if n := c.Add("axfr", []string{"api", "old", "OLD"}); n != 1 {
		t.Errorf("second source added %d, want 1 (old)", n)
	}
	// #273: every source that proposed a name, the wordlist first; a name no
	// source gave (an entry, or a -recursive child) is the wordlist's.
	for name, want := range map[string][]string{
		"www.example.com":      {"wordlist", "wayback"},
		"WWW.Example.com":      {"wordlist", "wayback"},
		"mail.example.com":     {"wordlist"},
		"api.example.com":      {"wayback", "axfr"},
		"old.example.com":      {"axfr"},
		"mail.api.example.com": {"wordlist"},
	} {
		if got := c.SourcesOf(name); !slices.Equal(got, want) {
			t.Errorf("sources of %s = %v, want %v", name, got, want)
		}
	}
	if want := []string{"www", "mail", "api", "old"}; !slices.Equal(c.Entries(), want) {
		t.Errorf("entries = %v, want %v", c.Entries(), want)
	}
	if _, ok := c.Seeds()["old.example.com"]; !ok || len(shared) != 1 {
		t.Errorf("seeds = %v (shared %v): want the names added to a copy only", c.Seeds(), shared)
	}
	if got := (*Set)(nil).SourcesOf("www.example.com"); !slices.Equal(got, FromWordlist) {
		t.Errorf("nil set: sources = %v, want wordlist", got)
	}
}

// TestNoWordlistSizedMap covers #321: merging a few source names or
// permutations into a large wordlist checks them against the entries without
// building a map as large as the wordlist.
func TestNoWordlistSizedMap(t *testing.T) {
	const size = 200_000 // a map of these would take several MB
	entries := make([]string, size, size+64)
	for i := range entries {
		entries[i] = fmt.Sprintf("w%d", i)
	}
	allocated := func(fn func()) uint64 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		fn()
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	const limit = 1 << 20

	c := New("example.com", entries, nil)
	var added int
	if b := allocated(func() { added = c.Add("ct", []string{"api", "w7", "dev"}) }); b > limit {
		t.Errorf("Add allocated %d bytes, want at most %d", b, limit)
	}
	if added != 2 || len(c.Entries()) != size+2 {
		t.Errorf("added %d (%d entries), want 2 (%d)", added, len(c.Entries()), size+2)
	}
	if got := c.SourcesOf("w7.example.com"); !slices.Equal(got, []string{"wordlist", "ct"}) {
		t.Errorf("sources of w7 = %v, want [wordlist ct]", got)
	}

	var perms []string
	if b := allocated(func() { perms, _, _ = Permutations("example.com", nil, entries, []string{"api"}) }); b > limit {
		t.Errorf("Permutations allocated %d bytes, want at most %d", b, limit)
	}
	if len(perms) == 0 || slices.Contains(perms, "api") {
		t.Errorf("permutations = %v", perms)
	}
}

// TestPermutationsRespectNameLength covers #111: candidates whose full name
// passes 253 characters are dropped, not queried.
func TestPermutationsRespectNameLength(t *testing.T) {
	label := strings.Repeat("a", 60)
	target := strings.Join([]string{label, label, label, "example"}, ".") // 191 characters
	seed := strings.Repeat("b", 55) + "." + target                        // 247 characters
	perms, tooLong, _ := Permutations(target, nil, nil, RelativeSeeds(target, []string{seed}, nil))
	if tooLong == 0 || len(perms) == 0 {
		t.Fatalf("%d candidates, %d too long; want some of each", len(perms), tooLong)
	}
	for _, c := range perms {
		if n := len(c) + 1 + len(target); n > 253 {
			t.Errorf("candidate %s is %d characters long", c, n)
		}
	}
}

// TestPermutationsCapped covers #400: a seed list that would build more than
// MaxPermutations candidates stops there, the same way every time, so a
// resumed pass rebuilds the same list.
func TestPermutationsCapped(t *testing.T) {
	seeds := make([]string, MaxPermutations/90+100)
	for i := range seeds {
		seeds[i] = fmt.Sprintf("h%06d", i)
	}
	slices.Sort(seeds)
	a, _, capped := Permutations("example.com", nil, nil, seeds)
	if !capped || len(a) != MaxPermutations {
		t.Fatalf("%d candidates, capped %v; want %d, capped", len(a), capped, MaxPermutations)
	}
	b, _, _ := Permutations("example.com", nil, nil, seeds)
	if !slices.Equal(a, b) {
		t.Error("two builds from the same seeds differ")
	}
	if _, _, capped := Permutations("example.com", nil, nil, seeds[:10]); capped {
		t.Error("ten seeds reported as capped")
	}
}

// BenchmarkPermutations50k covers #400: the pass for 50,000 seed names, as
// a large Certificate Transparency footprint gives.
func BenchmarkPermutations50k(b *testing.B) {
	seeds := make([]string, 50_000)
	for i := range seeds {
		seeds[i] = fmt.Sprintf("host%05d", i)
	}
	slices.Sort(seeds)
	entries := []string{"www", "api", "dev"}
	b.ReportAllocs()
	for b.Loop() {
		_, _, _ = Permutations("example.com", nil, entries, seeds)
	}
}

// TestAddDoesNotCopyEntries covers #365 item 2: the wordlist's entries come
// with no spare capacity (wordlist.Prepared.For shares them across -dL
// targets), and one source name used to copy the whole slice once per
// target. The names a source adds are now kept apart from the entries.
func TestAddDoesNotCopyEntries(t *testing.T) {
	const size = 1_000_000 // a copy of these headers is 16 MB or more
	entries := make([]string, size)
	for i := range entries {
		entries[i] = fmt.Sprintf("w%d", i)
	}
	entries = entries[:size:size]
	c := New("example.com", entries, nil)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	added := c.Add("ct", []string{"new", "w7"})
	runtime.ReadMemStats(&after)
	if b, limit := after.TotalAlloc-before.TotalAlloc, uint64(1<<20); b > limit {
		t.Errorf("Add allocated %d bytes for one new name, want at most %d (no copy of the entries)", b, limit)
	}
	base, extra := c.Lists()
	if added != 1 || !slices.Equal(extra, []string{"new"}) {
		t.Errorf("added %d, extra %q; want 1, [new]", added, extra)
	}
	if len(base) != size || &base[0] != &entries[0] {
		t.Error("Lists did not return the entries New was given")
	}
	if got := c.Entries(); len(got) != size+1 || got[size] != "new" {
		t.Errorf("Entries has %d names ending %q, want %d ending new", len(got), got[len(got)-1], size+1)
	}
	if again := c.Add("wayback", []string{"new", "other"}); again != 1 {
		t.Errorf("a second source added %d names, want 1 (new was added before)", again)
	}
}

// TestAssemble covers #472: every front end joins a target's candidates
// through Assemble, so the order is fixed (entries, each source in turn, the
// zone transfer, the NSEC walk, the service names), each part's count is
// the names it added, and the service names seed no permutation.
func TestAssemble(t *testing.T) {
	entries := []string{"www", "mail", "_sip._tcp"}
	seeds := map[string]struct{}{"seed.example.com": {}}
	set, added := Assemble("example.com", entries, seeds, Plan{
		Sources:      []Proposal{{Source: "ct", Names: []string{"api", "www"}}, {Source: "wayback", Names: []string{"old", "api"}}},
		Transfer:     []string{"db", "old"},
		Walked:       []string{"vpn", "db"},
		ServiceNames: true,
	})
	gotEntries, extra := set.Lists()
	if !slices.Equal(gotEntries, entries) {
		t.Errorf("entries = %v, want them untouched", gotEntries)
	}
	srv := slices.DeleteFunc(ServiceNames(), func(n string) bool { return n == "_sip._tcp" })
	if want := append([]string{"api", "old", "db", "vpn"}, srv...); !slices.Equal(extra, want) {
		t.Errorf("extra = %v..., want api, old, db, vpn and then the service names", extra[:min(len(extra), 6)])
	}
	if !slices.Equal(added.Sources, []int{1, 1}) || added.Transfer != 1 || added.Walked != 1 || added.ServiceNames != len(srv) {
		t.Errorf("added = %+v, want 1 and 1 from the sources, 1 transferred, 1 walked and %d service names", added, len(srv))
	}
	if got := set.SourcesOf("old.example.com"); !slices.Equal(got, []string{"wayback", AXFR}) {
		t.Errorf("sources of old = %v, want [wayback axfr]", got)
	}
	if got := set.SourcesOf("_sip._tcp.example.com"); !slices.Equal(got, []string{Wordlist, SRV}) {
		t.Errorf("sources of _sip._tcp = %v, want [wordlist srv]", got)
	}
	if _, ok := set.Seeds()["_ldap._tcp.example.com"]; ok {
		t.Error("a service name seeds the permutation pass")
	}
	if _, ok := set.Seeds()["vpn.example.com"]; !ok || len(seeds) != 1 {
		t.Errorf("walked names must seed the permutation pass without writing to the caller's map (now %d names)", len(seeds))
	}

	// With nothing proposed, the set is the wordlist's alone.
	plain, added := Assemble("example.com", entries, nil, Plan{})
	if _, extra := plain.Lists(); len(extra) != 0 || added.ServiceNames != 0 || len(added.Sources) != 0 {
		t.Errorf("empty plan: extra %v, added %+v", extra, added)
	}
}

// TestManySources covers #493: a set names the right source for every name
// however many sources proposed names, where one byte of source bits held
// only seven. A name several sources proposed lists each of them once, in
// the order they were first added, also when one source adds names twice.
func TestManySources(t *testing.T) {
	const sources = 70
	c := New("example.com", []string{"www"}, nil)
	for i := range sources {
		c.Add(fmt.Sprintf("s%d", i), []string{fmt.Sprintf("n%d", i), "shared", "www"})
	}
	for i := range sources {
		name, want := fmt.Sprintf("n%d.example.com", i), []string{fmt.Sprintf("s%d", i)}
		if got := c.SourcesOf(name); !slices.Equal(got, want) {
			t.Errorf("sources of %s = %v, want %v", name, got, want)
		}
	}
	all := make([]string, sources)
	for i := range all {
		all[i] = fmt.Sprintf("s%d", i)
	}
	if got := c.SourcesOf("shared.example.com"); !slices.Equal(got, all) {
		t.Errorf("sources of shared = %v, want all %d sources", got, sources)
	}
	if got := c.SourcesOf("www.example.com"); !slices.Equal(got, append([]string{Wordlist}, all...)) {
		t.Errorf("sources of www = %v, want the wordlist and all %d sources", got, sources)
	}

	// A source that adds names a second time keeps its one label and place.
	c.Add("s3", []string{"n3", "n69", "late"})
	for name, want := range map[string][]string{
		"n3.example.com":   {"s3"},
		"n69.example.com":  {"s3", "s69"},
		"late.example.com": {"s3"},
	} {
		if got := c.SourcesOf(name); !slices.Equal(got, want) {
			t.Errorf("sources of %s = %v, want %v", name, got, want)
		}
	}
}

// TestAddKeepsDoubledSuffix covers #604: a source's names are relative to
// the target, so one that ends in the target is the host with the target
// twice (a zone-file owner written without its final dot), not a pasted
// full name to cut down, and its source is credited for that host only.
func TestAddKeepsDoubledSuffix(t *testing.T) {
	c := New("example.com", []string{"www"}, nil)
	if n := c.Add(AXFR, []string{"www.example.com", "api.example.com"}); n != 2 {
		t.Errorf("Add = %d, want both doubled names added", n)
	}
	if got, want := c.Entries(), []string{"www", "www.example.com", "api.example.com"}; !slices.Equal(got, want) {
		t.Errorf("Entries = %v, want %v", got, want)
	}
	if got := c.SourcesOf("www.example.com"); slices.Contains(got, AXFR) {
		t.Errorf("SourcesOf(www.example.com) = %v, want no axfr: the transfer gave www.example.com.example.com", got)
	}
	if got := c.SourcesOf("www.example.com.example.com"); !slices.Contains(got, AXFR) {
		t.Errorf("SourcesOf(www.example.com.example.com) = %v, want axfr", got)
	}
}
