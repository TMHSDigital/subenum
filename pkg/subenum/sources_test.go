package subenum_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/internal/passive"
	"github.com/TMHSDigital/subenum/pkg/subenum"
)

type staticSource []string

func (s staticSource) Names(context.Context, string) ([]string, error) { return s, nil }

type failingSource struct{}

func (failingSource) Names(context.Context, string) ([]string, error) {
	return nil, errors.New("index unavailable")
}

// namedSource is a source with a Name method, which labels its results.
type namedSource struct {
	name  string
	names []string
}

func (s namedSource) Name() string                                    { return s.name }
func (s namedSource) Names(context.Context, string) ([]string, error) { return s.names, nil }

// TestSources covers #193: a source's names are scanned after Words, and a
// failing source is a notice, not a failed scan. Each result names what
// proposed it (#273).
func TestSources(t *testing.T) {
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch q.Name {
		case "example.test", "www.example.test", "legacy.example.test", "cmdb.example.test":
			if q.Type == dnsmessage.TypeA {
				return dnstest.Reply{A: []string{"192.0.2.10"}}
			}
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	})
	events, err := subenum.Run(context.Background(), subenum.Config{
		Domain:   "example.test",
		Words:    []string{"www"},
		Resolver: srv.Addr,
		Types:    []string{"A"},
		// Generous, so a preflight under full-suite load cannot time out
		// and end the scan before any name is looked up (#452).
		Timeout:  10 * time.Second,
		Attempts: 2,
		Sources: []subenum.Source{staticSource{"legacy", "www", "bad name!"}, failingSource{},
			namedSource{"inventory", []string{"cmdb", "legacy"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sources := map[string][]string{}
	var notice *subenum.Event
	for ev := range events {
		switch {
		case ev.Kind == subenum.KindError:
			t.Errorf("scan error: %s", ev.Message) // the real reason, not an empty map
		case ev.Kind == subenum.KindResult:
			sources[ev.Result.Name] = ev.Result.Sources
		case ev.Kind == subenum.KindNotice && ev.Notice == subenum.NoticeSource:
			notice = &ev
		}
	}
	want := map[string][]string{
		"www.example.test":    {"wordlist", "Sources[0]"},
		"legacy.example.test": {"Sources[0]", "inventory"},
		"cmdb.example.test":   {"inventory"},
	}
	if !reflect.DeepEqual(sources, want) {
		t.Errorf("results and their sources = %q, want %q", sources, want)
	}
	if notice == nil {
		t.Error("the failing source sent no NoticeSource event")
	}
	if n := srv.QueriesFor("www.example.test", dnsmessage.TypeA); n != 1 {
		t.Errorf("www was looked up %d times; a source repeating a word must not add it twice", n)
	}
}

// TestSourcesWithoutWords covers #527: an empty Words with Sources tests
// only the sources' names, where without Sources, or with only NSEC3Collect
// (#608), it is ErrNoWords.
func TestSourcesWithoutWords(t *testing.T) {
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch q.Name {
		case "example.test", "legacy.example.test":
			if q.Type == dnsmessage.TypeA {
				return dnstest.Reply{A: []string{"192.0.2.10"}}
			}
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	})
	cfg := subenum.Config{Domain: "example.test", Words: []string{}, Resolver: srv.Addr, Types: []string{"A"},
		Timeout: 10 * time.Second, Attempts: 2}
	if err := cfg.Validate(); !errors.Is(err, subenum.ErrNoWords) {
		t.Errorf("no words and no sources: got %v, want ErrNoWords", err)
	}
	// NSEC3Collect only orders the names to test and adds none (#608).
	cfg.Sources = []subenum.Source{subenum.NSEC3Collect(subenum.ZoneOptions{Resolver: srv.Addr})}
	if err := cfg.Validate(); !errors.Is(err, subenum.ErrNoWords) {
		t.Errorf("no words and only NSEC3Collect: got %v, want ErrNoWords", err)
	}
	cfg.Sources = []subenum.Source{staticSource{"legacy", "gone"}}
	events, err := subenum.Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	var stats subenum.Stats
	for ev := range events {
		switch ev.Kind {
		case subenum.KindError:
			t.Errorf("scan error: %s", ev.Message)
		case subenum.KindResult:
			found = append(found, ev.Result.Name)
		case subenum.KindDone:
			stats = ev.Stats
		}
	}
	if !reflect.DeepEqual(found, []string{"legacy.example.test"}) {
		t.Errorf("found %q, want only the source's live name", found)
	}
	if stats.Total() != 2 {
		t.Errorf("tested %d names, want the source's 2", stats.Total())
	}
	if n := srv.QueriesFor("www.example.test", dnsmessage.TypeA); n != 0 {
		t.Errorf("a default word was looked up %d times", n)
	}
}

// TestFailedSourceLowersVerdict covers #563: a failed source is in
// Stats.SourcesFailed and makes the verdict degraded next to Words, and
// with no Words and every source failed, Scan returns an error and the
// verdict is unreliable instead of "complete" over zero lookups.
func TestFailedSourceLowersVerdict(t *testing.T) {
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		if q.Name == "example.test" && q.Type == dnsmessage.TypeA {
			return dnstest.Reply{A: []string{"192.0.2.10"}}
		}
		return dnstest.NXDomain
	})
	cfg := subenum.Config{Domain: "example.test", Words: []string{"www"}, Resolver: srv.Addr, Types: []string{"A"},
		Timeout: 10 * time.Second, Attempts: 2,
		Sources: []subenum.Source{namedSource{"inventory", []string{"cmdb"}}, failingSource{}}}
	_, stats, err := subenum.Scan(context.Background(), cfg)
	if err != nil {
		t.Fatalf("one source of two failed next to Words: %v, want no error", err)
	}
	if !reflect.DeepEqual(stats.SourcesFailed, []string{"Sources[1]"}) {
		t.Errorf("SourcesFailed = %q, want the failing source", stats.SourcesFailed)
	}
	if v, reason := stats.Verdict(false); v != subenum.VerdictDegraded || !strings.Contains(reason, "Sources[1]") {
		t.Errorf("verdict %s (%s), want degraded naming Sources[1]", v, reason)
	}

	cfg.Words, cfg.Sources = []string{}, []subenum.Source{failingSource{}}
	results, stats, err := subenum.Scan(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "every source failed") {
		t.Errorf("no Words and every source failed: err %v, want an error saying so", err)
	}
	if len(results) != 0 || stats.Total() != 0 {
		t.Errorf("got %d results over %d lookups, want none", len(results), stats.Total())
	}
	if v, _ := stats.Verdict(false); v != subenum.VerdictUnreliable {
		t.Errorf("verdict %s, want unreliable", v)
	}
}

// rendezvousSource answers only once every source sharing its WaitGroup has
// been asked, so sources asked one after another would wait forever.
type rendezvousSource struct {
	wg    *sync.WaitGroup
	names []string
}

func (s rendezvousSource) Names(ctx context.Context, _ string) ([]string, error) {
	s.wg.Done()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
		return s.names, nil
	case <-time.After(5 * time.Second):
		return nil, errors.New("the other source was never asked: sources ran one at a time")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// TestSourcesRunAtOnce covers #271: a target's sources are asked
// concurrently, so their latencies do not add up.
func TestSourcesRunAtOnce(t *testing.T) {
	var wg sync.WaitGroup
	wg.Add(2)
	srv := dnstest.Start(t, func(dnstest.Query) dnstest.Reply { return dnstest.NXDomain })
	start := time.Now()
	_, stats, err := subenum.Scan(context.Background(), subenum.Config{
		Domain: "example.test", Words: []string{"www"}, Resolver: srv.Addr, Types: []string{"A"},
		Timeout: 10 * time.Second, Attempts: 2,
		Sources: []subenum.Source{rendezvousSource{&wg, []string{"a"}}, rendezvousSource{&wg, []string{"b"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 4*time.Second {
		t.Fatalf("sources took %v: they ran one at a time", time.Since(start))
	}
	if got := stats.NXDomain; got != 3 {
		t.Errorf("looked up %d names, want www plus both sources' names", got)
	}
}

type truncatedSource []string

func (s truncatedSource) Names(context.Context, string) ([]string, error) {
	return s, &passive.Truncated{Source: "wayback", Why: "the index returned its limit"}
}

// TestTruncatedSourceIsScanned covers #272: a source that stopped at a
// limit still has its names scanned, with a notice that some may be missing.
func TestTruncatedSourceIsScanned(t *testing.T) {
	srv := dnstest.Start(t, func(dnstest.Query) dnstest.Reply { return dnstest.NXDomain })
	events, err := subenum.Run(context.Background(), subenum.Config{
		Domain: "example.test", Words: []string{"www"}, Resolver: srv.Addr, Types: []string{"A"},
		Timeout: 10 * time.Second, Attempts: 2,
		Sources: []subenum.Source{truncatedSource{"old"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var notice string
	var stats subenum.Stats
	for ev := range events {
		switch {
		case ev.Kind == subenum.KindNotice && ev.Notice == subenum.NoticeSource:
			notice = ev.Message
		case ev.Kind == subenum.KindDone:
			stats = ev.Stats
		}
	}
	if stats.NXDomain != 2 {
		t.Errorf("looked up %d names, want www and the truncated source's old", stats.NXDomain)
	}
	if !strings.Contains(notice, "truncated") || !strings.Contains(notice, "scanning its 1 names") {
		t.Errorf("notice = %q, want it to say the source was truncated and its names scanned", notice)
	}
}

// TestSourcesIgnoredWhenSimulated: a simulation sends nothing off the
// machine, sources included.
func TestSourcesIgnoredWhenSimulated(t *testing.T) {
	asked := false
	src := sourceFunc(func() { asked = true })
	_, _, err := subenum.Scan(context.Background(), subenum.Config{Domain: "example.com", Words: []string{"www"}, Simulate: true, Seed: 1, Sources: []subenum.Source{src}})
	if err != nil {
		t.Fatal(err)
	}
	if asked {
		t.Error("a simulated scan asked its sources")
	}
}

type sourceFunc func()

func (f sourceFunc) Names(context.Context, string) ([]string, error) { f(); return nil, nil }

func TestBuiltinSources(t *testing.T) {
	if subenum.CertificateTransparency() == nil || subenum.WaybackMachine() == nil {
		t.Fatal("a built-in source is nil")
	}
}

// TestBuiltinSourceLabels covers #486: every exported source constructor
// returns a source labelled as the CLI labels it.
func TestBuiltinSourceLabels(t *testing.T) {
	for want, src := range map[string]subenum.Source{
		"ct":          subenum.CertificateTransparency(),
		"wayback":     subenum.WaybackMachine(),
		"certspotter": subenum.CertSpotter(),
		"otx":         subenum.OTX(),
	} {
		n, ok := src.(interface{ Name() string })
		if src == nil || !ok || n.Name() != want {
			t.Errorf("source %T: label %v, want %q", src, n, want)
		}
	}
}
