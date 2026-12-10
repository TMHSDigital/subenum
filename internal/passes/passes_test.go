package passes

import (
	"slices"
	"strings"
	"testing"

	"github.com/TMHSDigital/subenum/internal/ptrpass"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// TestRemaining covers #506: the one budget calculation every front end
// uses.
func TestRemaining(t *testing.T) {
	for _, tc := range []struct {
		max   int
		spent int64
		left  int
		ok    bool
	}{{0, 99, 0, true}, {10, 3, 7, true}, {10, 10, 0, false}, {10, 12, -2, false}} {
		if left, ok := Remaining(tc.max, tc.spent); left != tc.left || ok != tc.ok {
			t.Errorf("Remaining(%d, %d) = %d, %v; want %d, %v", tc.max, tc.spent, left, ok, tc.left, tc.ok)
		}
	}
	if ev := Untested(4); ev.Kind != scan.EventDone || ev.Total != 4 || ev.Stats.Skipped != 4 {
		t.Errorf("Untested(4) = %+v", ev)
	}
}

// TestFlat covers #506: a later pass is one level deep, follows no
// records, has no extra or deeper entries, reuses the wildcard check and
// gets what is left of the budget.
func TestFlat(t *testing.T) {
	wc := &scan.WildcardCheck{}
	cfg := scan.Config{Domain: "example.com", Entries: []string{"www"}, Extra: []string{"x"}, RecursiveEntries: []string{"y"},
		Recursive: true, Depth: 3, FollowRecords: true, MaxQueries: 100}
	got := Flat(cfg, []string{"api-dev"}, 40, wc)
	if !slices.Equal(got.Entries, []string{"api-dev"}) || got.Extra != nil || got.RecursiveEntries != nil ||
		got.Recursive || got.Depth != 1 || got.FollowRecords || got.WildcardCheck != wc || got.MaxQueries != 40 || got.Domain != "example.com" {
		t.Errorf("Flat = %+v", got)
	}
	if unlimited := Flat(scan.Config{}, nil, 40, nil); unlimited.MaxQueries != 0 {
		t.Errorf("an unlimited scan's pass got MaxQueries %d", unlimited.MaxQueries)
	}
}

// TestPermutations covers #506: the seeds are the names found under the
// target, and candidates already tested are left out.
func TestPermutations(t *testing.T) {
	rel, cands, _, _ := Permutations("example.com", []string{"api.example.com", "other.org"}, nil, []string{"dev"}, []string{"api-dev"}, nil)
	if !slices.Equal(rel, []string{"api"}) || slices.Contains(cands, "api-dev") || !slices.Contains(cands, "dev-api") {
		t.Errorf("seeds %v, candidates %v", rel, cands)
	}
	if rel, cands, _, _ := Permutations("example.com", nil, nil, nil, nil, nil); rel != nil || cands != nil {
		t.Errorf("no names: %v, %v", rel, cands)
	}
}

// TestPTRLookupsNotes covers #506: every front end reports the same PTR
// lookup notes, in its own words.
func TestPTRLookupsNotes(t *testing.T) {
	terms := Terms{MaxQueries: "MaxQueries", MaxDuration: "MaxDuration", Exclude: "Exclude"}
	notes := PTRLookups(terms, ptrpass.Lookups{Asked: 4, Failed: 1, Excluded: 2, Capped: 3, Expired: true}, 9, 4)
	var texts []string
	for _, n := range notes {
		texts = append(texts, n.Text)
	}
	got := strings.Join(texts, "|")
	for _, want := range []string{"1 of 4 reverse lookups failed", "skipped 2 addresses whose reverse names Exclude rules out", "MaxQueries of 4 left 3 addresses unasked", "MaxDuration ran out after 4 of 9 addresses"} {
		if !strings.Contains(got, want) {
			t.Errorf("notes %q lack %q", got, want)
		}
	}
	if len(notes) != 4 || !notes[0].Warning || notes[1].Warning {
		t.Errorf("notes %+v: want four, the failed lookups first as the warning", notes)
	}
}
