package scan

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/dns"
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

	// #574: a First candidate that is a multi-label entry is counted once
	// when a budget stops a recursive scan without -exclude.
	for _, cfg := range []Config{
		{Entries: []string{"a", "b.x"}, First: []int{1}, MaxQueries: 1, Recursive: true},
		{Entries: []string{"a", "b.x", "c", "d"}, First: []int{1}, MaxQueries: 2, Recursive: true},
		{Entries: []string{"a", "b.x", "c", "d"}, First: []int{1}, MaxQueries: 2, Recursive: true, Exclude: []string{"zz.example.com"}},
	} {
		d := testDispatcher(cfg, 2)
		got := drain(d)
		if len(got) == 0 || got[0] != "b.x.example.com" {
			t.Errorf("%+v: tested %v, want b.x first", cfg, got)
		}
		if n := len(cfg.Entries); d.admitted+d.skipped+d.excluded != n {
			t.Errorf("%+v: admitted %d skipped %d excluded %d, want %d in all", cfg, d.admitted, d.skipped, d.excluded, n)
		}
	}

	// A resumed scan ignores First indexes before where it resumes.
	d = testDispatcher(Config{Entries: []string{"a", "b", "c"}, First: []int{0, 2}, ResumeFrom: 1}, 1)
	if got := drain(d); !slices.Equal(got, []string{"c.example.com", "b.example.com"}) {
		t.Errorf("resumed: %v", got)
	}
}

// TestDispatcherBudgetsFirstAndFollowed covers #555: -max-queries and the
// deadline stop the First candidates and the FollowRecords queue as they
// stop the rest, and every name left is still counted.
func TestDispatcherBudgetsFirstAndFollowed(t *testing.T) {
	entries := []string{"a", "b", "c", "d", "e", "f"}

	d := testDispatcher(Config{Entries: entries, First: []int{1, 2, 3, 4}, MaxQueries: 2}, 1)
	if got := drain(d); !slices.Equal(got, []string{"b.example.com", "c.example.com"}) {
		t.Errorf("firsts over the cap: tested %v, want b and c", got)
	}
	if d.admitted+d.skipped != len(entries) {
		t.Errorf("firsts over the cap: admitted %d skipped %d, want %d in all", d.admitted, d.skipped, len(entries))
	}

	d = testDispatcher(Config{Entries: entries, First: []int{1}, Deadline: time.Now().Add(-time.Second)}, 1)
	if _, ok := d.next(); ok || !d.expired {
		t.Errorf("firsts past the deadline: admitted a job (expired %v)", d.expired)
	}

	follows := []string{"x1.example.com", "x2.example.com", "x3.example.com", "x4.example.com", "x5.example.com"}
	d = testDispatcher(Config{Entries: entries, MaxQueries: 2}, 1)
	if got := len(drain(d)); got != 2 {
		t.Fatalf("admitted %d before the follows, want 2", got)
	}
	d.follow(follows)
	if _, ok := d.next(); ok {
		t.Error("follow queue over the cap: admitted a followed name")
	}
	if want := len(entries) + len(follows); d.admitted+d.skipped+d.followDropped != want {
		t.Errorf("follow queue over the cap: admitted %d skipped %d dropped %d, want %d in all", d.admitted, d.skipped, d.followDropped, want)
	}

	d = testDispatcher(Config{Entries: entries}, 1)
	d.follow(follows)
	d.cfg.Deadline = time.Now().Add(-time.Second)
	if _, ok := d.next(); ok || !d.expired {
		t.Errorf("follow queue past the deadline: admitted a job (expired %v)", d.expired)
	}
	if d.skipped < len(follows) {
		t.Errorf("follow queue past the deadline: skipped %d, want the %d queued follows among them", d.skipped, len(follows))
	}
}

// TestRunFollowRecordsUnderCap covers #555 end to end: with -max-queries 1
// the found name's CNAME target is queued, then skipped, not looked up.
func TestRunFollowRecordsUnderCap(t *testing.T) {
	var looked []string
	var mu sync.Mutex
	cfg := Config{
		Domain: "example.com", Entries: []string{"www"}, Concurrency: 1,
		Timeout: time.Second, Simulate: true, Attempts: 1, Types: []string{"A", "CNAME"},
		FollowRecords: true, MaxQueries: 1,
		resolveHook: func(_ context.Context, name string) ([]dns.Record, dns.Outcome) {
			mu.Lock()
			looked = append(looked, name)
			mu.Unlock()
			if name == "www.example.com" {
				return []dns.Record{{Type: "CNAME", Value: "edge.example.com"}}, dns.OutcomeFound
			}
			return nil, dns.OutcomeNXDomain
		},
	}
	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)
	done, errs, _ := collect(events)
	if len(errs) > 0 || done == nil {
		t.Fatalf("errors %v, done %v", errs, done)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(looked, []string{"www.example.com"}) || done.Processed != 1 || done.Stats.Skipped != 1 {
		t.Errorf("looked up %v, processed %d, skipped %d; want only www, with edge skipped", looked, done.Processed, done.Stats.Skipped)
	}
}
