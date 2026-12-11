package scan

import (
	"slices"
	"testing"
)

// TestDispatcherFirst covers #477: the First candidates are tested before
// the rest, each once, and under a budget every candidate is still either
// tested or skipped, whichever way the dispatcher counts the ones left.
func TestDispatcherFirst(t *testing.T) {
	d := testDispatcher(Config{Entries: []string{"a", "b", "c", "d"}, Extra: []string{"x"}, First: []int{2, 4, 99, 2}}, 1)
	got := drain(d)
	if want := []string{"c.example.com", "x.example.com", "a.example.com", "b.example.com", "d.example.com"}; !slices.Equal(got, want) {
		t.Errorf("order %v, want %v", got, want)
	}

	for _, cfg := range []Config{
		{Entries: []string{"a", "b", "c", "d"}, First: []int{3}, MaxQueries: 2},
		{Entries: []string{"a", "b", "c", "d"}, First: []int{3}, MaxQueries: 2, Exclude: []string{"zz.example.com"}},
		{Entries: []string{"a", "b.x", "c", "d"}, First: []int{3}, MaxQueries: 2, Recursive: true},
		{Entries: []string{"a", "b.x", "c", "d"}, First: []int{3}, MaxQueries: 2, Exclude: []string{"zz.example.com"}, Recursive: true},
	} {
		d := testDispatcher(cfg, 2)
		got := drain(d)
		if len(got) != 2 || got[0] != "d.example.com" {
			t.Errorf("%+v: tested %v, want d first and 2 in all", cfg, got)
		}
		if d.admitted+d.skipped+d.excluded != 4 {
			t.Errorf("%+v: admitted %d skipped %d excluded %d, want 4 in all", cfg, d.admitted, d.skipped, d.excluded)
		}
	}

	// A resumed scan ignores First indexes before where it resumes.
	d = testDispatcher(Config{Entries: []string{"a", "b", "c"}, First: []int{0, 2}, ResumeFrom: 1}, 1)
	if got := drain(d); !slices.Equal(got, []string{"c.example.com", "b.example.com"}) {
		t.Errorf("resumed: %v", got)
	}
}
