package subenum_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/internal/labzone"
	"github.com/TMHSDigital/subenum/pkg/subenum"
)

// resumeWords is a list long enough that a paced scan can be stopped in it.
func resumeWords() []string {
	words := make([]string, 120)
	for i := range words {
		words[i] = fmt.Sprintf("host%03d", i)
	}
	return words
}

// stopAfter runs cfg and cancels it once n results have arrived, returning
// what it found and its final Stats.
func stopAfter(t *testing.T, cfg subenum.Config, n int) ([]subenum.Result, subenum.Stats) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events, err := subenum.Run(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	var results []subenum.Result
	var stats subenum.Stats
	for ev := range events {
		switch ev.Kind {
		case subenum.KindResult:
			results = append(results, ev.Result)
			if len(results) == n {
				cancel()
			}
		case subenum.KindDone:
			stats = ev.Stats
		}
	}
	return results, stats
}

func sortedNames(results []subenum.Result) []string {
	out := make([]string, 0, len(results))
	for _, r := range results {
		out = append(out, r.Name)
	}
	slices.Sort(out)
	return out
}

// TestCheckpointResume covers #609: a scan stopped partway sets
// Stats.Checkpoint, and a scan given it as ResumeFrom sends the stopped
// part's results again and tests only the rest. Together they find what an
// uninterrupted scan finds, and the final Stats count each name once.
func TestCheckpointResume(t *testing.T) {
	cfg := subenum.Config{Domain: "example.com", Words: resumeWords(), Simulate: true, Seed: 11, HitRate: 30, Rate: 200, Concurrency: 4}
	want, wantStats, err := subenum.Scan(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if wantStats.Checkpoint != nil {
		t.Error("a finished scan set a Checkpoint")
	}

	first, stopped := stopAfter(t, cfg, 3)
	if len(stopped.Checkpoint) == 0 {
		t.Fatalf("a cancelled scan set no Checkpoint (stats %+v)", stopped)
	}
	if stopped.Total() >= wantStats.Total() {
		t.Fatalf("the scan was not stopped early: %d of %d names tested", stopped.Total(), wantStats.Total())
	}

	// Pacing may change on resume; Rate does.
	resumed := cfg
	resumed.Rate, resumed.ResumeFrom = 0, stopped.Checkpoint
	got, stats, err := subenum.Scan(context.Background(), resumed)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sortedNames(got), sortedNames(want)) {
		t.Errorf("resumed results %v,\nwant %v", sortedNames(got), sortedNames(want))
	}
	for _, r := range first {
		if !slices.Contains(sortedNames(got), r.Name) {
			t.Errorf("the resumed scan did not send %s, which the stopped one found", r.Name)
		}
	}
	if stats.Found != wantStats.Found || stats.Total() != wantStats.Total() || stats.NXDomain != wantStats.NXDomain {
		t.Errorf("resumed stats found %d, total %d, nxdomain %d; uninterrupted %d, %d, %d",
			stats.Found, stats.Total(), stats.NXDomain, wantStats.Found, wantStats.Total(), wantStats.NXDomain)
	}
	if stats.Checkpoint != nil {
		t.Error("a resumed scan that finished set a Checkpoint")
	}
}

// TestCheckpointRefusesOtherSettings covers #609: a Checkpoint is resumed
// only by a scan with the settings that decide what is tested; a different
// word list, record types or seed is ErrCheckpointMismatch, and bytes that
// are not a Checkpoint are refused too.
func TestCheckpointRefusesOtherSettings(t *testing.T) {
	cfg := subenum.Config{Domain: "example.com", Words: resumeWords(), Simulate: true, Seed: 11, HitRate: 30, Rate: 200, Concurrency: 4}
	_, stopped := stopAfter(t, cfg, 2)
	if len(stopped.Checkpoint) == 0 {
		t.Fatal("no Checkpoint")
	}
	for name, change := range map[string]func(*subenum.Config){
		"words":  func(c *subenum.Config) { c.Words = c.Words[1:] },
		"types":  func(c *subenum.Config) { c.Types = []string{"A"} },
		"domain": func(c *subenum.Config) { c.Domain = "example.org" },
		"seed":   func(c *subenum.Config) { c.Seed = 12 },
	} {
		c := cfg
		c.ResumeFrom = stopped.Checkpoint
		change(&c)
		if _, err := subenum.Run(context.Background(), c); !errors.Is(err, subenum.ErrCheckpointMismatch) {
			t.Errorf("%s changed: err %v, want ErrCheckpointMismatch", name, err)
		}
	}
	c := cfg
	c.ResumeFrom = subenum.Checkpoint("not a checkpoint")
	if _, err := subenum.Run(context.Background(), c); err == nil || !strings.Contains(err.Error(), "not a Checkpoint") {
		t.Errorf("garbage ResumeFrom: err %v", err)
	}
}

// TestCheckpointReplaysSources covers #609: a resumed scan does not ask its
// sources again; it reuses the names they gave the stopped scan, so the
// candidates keep their order. A name a source would give only now is not
// tested.
func TestCheckpointReplaysSources(t *testing.T) {
	z, err := labzone.Parse(strings.NewReader("@ NS ns1\nns1 A 127.0.0.1\nwww A 192.0.2.1\nlegacy A 192.0.2.10\nlater A 192.0.2.11\n"))
	if err != nil {
		t.Fatal(err)
	}
	srv := dnstest.Start(t, z.Handler([]string{"example.test"}))
	cfg := subenum.Config{Domain: "example.test", Words: append(resumeWords(), "www"), Resolver: srv.Addr, Types: []string{"A"},
		Timeout: 10 * time.Second, Attempts: 2, Rate: 100, Concurrency: 2,
		Sources: []subenum.Source{subenum.NamesSource([]string{"legacy.example.test"})}}
	ctx, cancel := context.WithCancel(context.Background())
	events, err := subenum.Run(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	var stopped subenum.Stats
	for ev := range events {
		if ev.Kind == subenum.KindProgress && ev.Processed >= 10 {
			cancel()
		}
		if ev.Kind == subenum.KindDone {
			stopped = ev.Stats
		}
	}
	cancel()
	if len(stopped.Checkpoint) == 0 {
		t.Fatalf("no Checkpoint (stats %+v)", stopped)
	}
	resumed := cfg
	resumed.Rate, resumed.ResumeFrom = 0, stopped.Checkpoint
	// The same label, other names: the saved ones are used.
	resumed.Sources = []subenum.Source{subenum.NamesSource([]string{"later.example.test"})}
	got, _, err := subenum.Scan(context.Background(), resumed)
	if err != nil {
		t.Fatal(err)
	}
	if n := sortedNames(got); !slices.Equal(n, []string{"legacy.example.test", "www.example.test"}) {
		t.Errorf("results %v, want legacy (the saved source's name) and www", n)
	}
	for _, r := range got {
		if r.Name == "legacy.example.test" && !slices.Equal(r.Sources, []string{"names"}) {
			t.Errorf("legacy sources %v, want names", r.Sources)
		}
	}
}
