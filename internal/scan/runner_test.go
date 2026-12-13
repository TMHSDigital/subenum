package scan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/dnstest"
)

// makeEntries builds a synthetic wordlist of n prefixes.
func makeEntries(n int) []string {
	entries := make([]string, n)
	for i := range entries {
		entries[i] = "p" + itoa(i)
	}
	return entries
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [20]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[pos:])
}

// TestRunSimulateConcurrent runs a simulate-mode scan with concurrency > 1 and
// asserts an EventDone arrives with Processed == Total. Under -race this also
// exercises the rand fix (simulate) and the ticker shutdown fix.
func TestRunSimulateConcurrent(t *testing.T) {
	total := int64(2000)
	cfg := Config{
		Domain:      "example.com",
		Entries:     makeEntries(int(total)),
		Concurrency: 16,
		Timeout:     time.Second,
		Simulate:    true,
		HitRate:     50,
		Attempts:    1,
	}

	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)

	var done *Event
	for ev := range events {
		if ev.Kind == EventDone {
			e := ev
			done = &e
		}
	}

	if done == nil {
		t.Fatal("no EventDone received")
	}
	if done.Total != total {
		t.Errorf("EventDone.Total = %d, want %d", done.Total, total)
	}
	if done.Processed != total {
		t.Errorf("EventDone.Processed = %d, want %d", done.Processed, total)
	}
}

// TestRunRecursiveEnqueuesChildren exercises the restructured queue lifecycle:
// resolved subdomains enqueue depth-capped children mid-scan. It asserts no
// panic (send on closed channel), clean completion, and that recursion expands
// the total beyond the initial entry count. Run under -race.
func TestRunRecursiveEnqueuesChildren(t *testing.T) {
	// hitRate 100 so every job resolves and spawns children, maximizing the
	// chance of catching a send-on-closed-channel race.
	cfg := Config{
		Domain:      "example.com",
		Entries:     []string{"www", "api", "dev"},
		Concurrency: 8,
		Timeout:     time.Second,
		Simulate:    true,
		HitRate:     100,
		Attempts:    1,
		Recursive:   true,
		Depth:       3,
	}

	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)

	var done *Event
	results := 0
	for ev := range events {
		switch ev.Kind {
		case EventResult:
			results++
		case EventDone:
			e := ev
			done = &e
		}
	}

	if done == nil {
		t.Fatal("no EventDone received")
	}
	// Initial 3 entries, each resolving and spawning 3 children to depth 3:
	// 3 + 3*3 + 3*3*3 = 39 unique jobs.
	if done.Total <= 3 {
		t.Errorf("expected recursion to expand total beyond initial 3, got %d", done.Total)
	}
	if done.Processed != done.Total {
		t.Errorf("Processed %d != Total %d", done.Processed, done.Total)
	}
	if int64(results) != done.Found {
		t.Errorf("result events %d != Found %d", results, done.Found)
	}
}

// TestRunRecursiveLoopProtection asserts the visited set prevents duplicate or
// cyclic work: with depth high and full resolution, the job count stays finite
// and equals the unique domain count.
func TestRunRecursiveLoopProtection(t *testing.T) {
	cfg := Config{
		Domain:      "example.com",
		Entries:     []string{"a", "b"},
		Concurrency: 4,
		Timeout:     time.Second,
		Simulate:    true,
		HitRate:     100,
		Attempts:    1,
		Recursive:   true,
		Depth:       4,
	}

	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)

	var done *Event
	for ev := range events {
		if ev.Kind == EventDone {
			e := ev
			done = &e
		}
	}
	if done == nil {
		t.Fatal("no EventDone received")
	}
	// 2 entries to depth 4: 2 + 4 + 8 + 16 = 30 unique jobs.
	if done.Total != 30 {
		t.Errorf("expected 30 unique jobs, got %d", done.Total)
	}
	if done.Processed != done.Total {
		t.Errorf("Processed %d != Total %d", done.Processed, done.Total)
	}
}

// TestRunRateLimit asserts that -rate paces queries: N queries at R qps should
// take at least (N-1)/R seconds. Uses simulate mode so it is network-free.
func TestRunRateLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping timing-sensitive rate limit test in short mode")
	}

	const queries = 20
	const rate = 10 // qps
	cfg := Config{
		Domain:      "example.com",
		Entries:     makeEntries(queries),
		Concurrency: 8,
		Timeout:     time.Second,
		Simulate:    true,
		HitRate:     50,
		Attempts:    1,
		Rate:        rate,
	}

	events := make(chan Event, 64)
	start := time.Now()
	go Run(context.Background(), cfg, events)
	for range events { //nolint:revive // draining
	}
	elapsed := time.Since(start)

	// Floor: the first tick fires after one interval, so expect at least
	// (queries-1)/rate seconds, with a margin for scheduling jitter.
	minExpected := time.Duration(float64(queries-1) / float64(rate) * 0.8 * float64(time.Second))
	if elapsed < minExpected {
		t.Errorf("rate-limited scan finished too fast: %s < %s", elapsed, minExpected)
	}
}

// TestRunContextCancel cancels mid-scan and asserts Run returns and closes the
// events channel promptly.
func TestRunContextCancel(t *testing.T) {
	cfg := Config{
		Domain:      "example.com",
		Entries:     makeEntries(100000),
		Concurrency: 8,
		Timeout:     time.Second,
		Simulate:    true,
		HitRate:     50,
		Attempts:    1,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan Event, 64)
	go Run(ctx, cfg, events)

	// Consume a few events, then cancel.
	received := 0
	for ev := range events {
		received++
		if received == 1 || ev.Kind == EventProgress {
			cancel()
		}
		if received > 20 {
			cancel()
		}
	}

	// Reaching here means the channel was closed (Run returned) after cancel.
	select {
	case _, ok := <-events:
		if ok {
			t.Fatal("events channel still open after Run returned")
		}
	default:
	}
}

// TestRunNamesBenchedListServer covers #567: a -dns-server list member that
// keeps failing is named in one notice when it is benched, and the scan's
// errors name the member dialed rather than the whole list.
func TestRunNamesBenchedListServer(t *testing.T) {
	bad := dnstest.Start(t, func(dnstest.Query) dnstest.Reply { return dnstest.Refused }).Addr
	good := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		if q.Name == "example.com" {
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	}).Addr
	list := bad + "," + good
	cfg := Config{
		Domain: "example.com", Entries: makeEntries(30),
		Concurrency: 1, Timeout: time.Second, Attempts: 1, Types: []string{"A"},
		Resolver: dns.NewResolver(time.Second, list), DNSServer: list,
	}
	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)
	var notices []string
	var done *Event
	for ev := range events {
		if ev.Kind == EventNotice && ev.Notice == NoticeResolver {
			notices = append(notices, ev.Message)
		}
		if ev.Kind == EventDone {
			e := ev
			done = &e
		}
	}
	if len(notices) != 1 || !strings.Contains(notices[0], bad) || strings.Contains(notices[0], good) {
		t.Fatalf("resolver notices %q; want one naming only %s", notices, bad)
	}
	// Each member's accounting reaches the stats, in list order.
	if done == nil {
		t.Fatal("no EventDone")
	}
	sv := done.Stats.Servers
	if len(sv) != 2 || sv[0].Addr != dns.DisplayServer(bad) || sv[1].Addr != dns.DisplayServer(good) {
		t.Fatalf("Servers %+v; want %s then %s", sv, bad, good)
	}
	if sv[0].Failed < 3 || sv[0].Benched < 1 || sv[0].Answered != 0 {
		t.Errorf("refusing member %+v; want at least 3 failures, a bench and no answers", sv[0])
	}
	if sv[1].Answered == 0 || sv[1].Failed != 0 || sv[1].Benched != 0 {
		t.Errorf("answering member %+v; want answers and no failures", sv[1])
	}
	// Two parts of one scan add up member by member.
	sum := done.Stats.AddCounts(done.Stats).Servers
	if len(sum) != 2 || sum[0].Failed != 2*sv[0].Failed || sum[1].Answered != 2*sv[1].Answered {
		t.Errorf("merged Servers %+v; want each count doubled from %+v", sum, sv)
	}

	// Both members refuse: the error names one of them, not the list.
	both := bad + "," + dnstest.Start(t, func(dnstest.Query) dnstest.Reply { return dnstest.Refused }).Addr
	l := dns.Lookup{Resolver: dns.NewResolver(time.Second, both), Timeout: time.Second, Types: []string{"A"}}
	_, _, err := l.ResolveTypes(context.Background(), "www.example.com")
	var de *net.DNSError
	if !errors.As(err, &de) {
		t.Fatalf("error %v; want a *net.DNSError", err)
	}
	if de.Server == "" || strings.Contains(de.Server, ",") || !strings.Contains(both, de.Server) {
		t.Fatalf("error %v names server %q; want one member of %s", err, de.Server, both)
	}
}

func collect(events <-chan Event) (done *Event, errs []Event, results int) {
	for ev := range events {
		switch ev.Kind {
		case EventResult:
			results++
		case EventError:
			errs = append(errs, ev)
		case EventDone:
			e := ev
			done = &e
		}
	}
	return done, errs, results
}

func hookOutcome(o dns.Outcome) func(context.Context, string) ([]dns.Record, dns.Outcome) {
	return func(context.Context, string) ([]dns.Record, dns.Outcome) {
		if o == dns.OutcomeFound {
			return []dns.Record{{Type: "A", Value: "192.0.2.1"}}, o
		}
		return nil, o
	}
}

// TestRunCancelDoesNotCountFailures covers #42: lookups in flight when the scan
// is cancelled must not be counted as failures, so an interrupt can neither
// inflate the "other" bucket nor trip the reliability guard.
func TestRunCancelDoesNotCountFailures(t *testing.T) {
	const fast = reliabilityMinJobs + 50
	var n atomic.Int64
	cfg := Config{
		Domain:      "example.com",
		Entries:     makeEntries(fast + 500),
		Concurrency: 100,
		Timeout:     time.Second,
		Simulate:    true,
		Attempts:    1,
		resolveHook: func(ctx context.Context, _ string) ([]dns.Record, dns.Outcome) {
			if n.Add(1) <= fast {
				return nil, dns.OutcomeNXDomain
			}
			// Block like a slow lookup, then fail the way an interrupted
			// net.Resolver call surfaces before classification.
			<-ctx.Done()
			return nil, dns.OutcomeOther
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan Event, 64)
	go Run(ctx, cfg, events)
	go func() {
		for n.Load() < fast+int64(cfg.Concurrency) {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	done, errs, _ := collect(events)

	if done == nil {
		t.Fatal("no EventDone received")
	}
	if len(errs) != 0 {
		t.Fatalf("cancellation produced an error event: %q", errs[0].Message)
	}
	if done.Stats.Other != 0 || done.Stats.Timeout != 0 || done.Stats.Refused != 0 {
		t.Fatalf("cancelled lookups counted as failures: %+v", done.Stats)
	}
	if done.Stats.Sum() != done.Processed {
		t.Errorf("stats sum %d != processed %d", done.Stats.Sum(), done.Processed)
	}
}

// TestRunStatsSumToProcessed injects a mix of classified outcomes in simulate
// mode and asserts every processed job is accounted for. Failure rate stays
// under the reliability threshold so the scan completes.
func TestRunStatsSumToProcessed(t *testing.T) {
	var n atomic.Int64
	cfg := Config{
		Domain:      "example.com",
		Entries:     makeEntries(250),
		Concurrency: 8,
		Timeout:     time.Second,
		Simulate:    true,
		Attempts:    1,
		resolveHook: func(context.Context, string) ([]dns.Record, dns.Outcome) {
			switch n.Add(1) % 10 {
			case 0:
				return []dns.Record{{Type: "A", Value: "192.0.2.1"}}, dns.OutcomeFound
			case 1:
				return nil, dns.OutcomeTimeout
			default:
				return nil, dns.OutcomeNXDomain
			}
		},
	}

	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)
	done, errs, results := collect(events)

	if done == nil {
		t.Fatal("no EventDone received")
	}
	if len(errs) != 0 {
		t.Fatalf("reliability guard fired unexpectedly: %q", errs[0].Message)
	}
	if done.Processed != done.Total {
		t.Errorf("Processed %d != Total %d", done.Processed, done.Total)
	}
	if done.Stats.Sum() != done.Processed {
		t.Errorf("stats sum %d != processed %d: %+v", done.Stats.Sum(), done.Processed, done.Stats)
	}
	if done.Found != done.Stats.Found {
		t.Errorf("Found %d != Stats.Found %d", done.Found, done.Stats.Found)
	}
	if int64(results) != done.Found {
		t.Errorf("result events %d != Found %d", results, done.Found)
	}
	if done.Stats.Timeout == 0 {
		t.Error("expected some timeout outcomes from the hook")
	}
	if done.Stats.NXDomain == 0 {
		t.Error("expected some nxdomain outcomes from the hook")
	}
}

// retryHook answers by name and by how often the name was asked: "ok" names
// resolve, "gone" names do not exist, and "flaky-*" names time out first and
// then answer as their suffix says ("flaky-ok", "flaky-gone", "flaky-down"
// never answers). It counts every call.
func retryHook(calls *sync.Map) func(context.Context, string) ([]dns.Record, dns.Outcome) {
	return func(_ context.Context, name string) ([]dns.Record, dns.Outcome) {
		n, _ := calls.LoadOrStore(name, new(atomic.Int64))
		call := n.(*atomic.Int64).Add(1)
		label, _, _ := strings.Cut(name, ".")
		label = strings.TrimRight(label, "0123456789")
		if rest, ok := strings.CutPrefix(label, "flaky-"); ok {
			if call == 1 || rest == "down" {
				return nil, dns.OutcomeTimeout
			}
			label = rest
		}
		if label == "ok" {
			return []dns.Record{{Type: "A", Value: "192.0.2.1"}}, dns.OutcomeFound
		}
		return nil, dns.OutcomeNXDomain
	}
}

// TestRunRetryInconclusive covers #217: with RetryInconclusive, names whose
// lookup timed out are looked up once more after the main pass; an answer
// moves them out of the timeout count, a found name is reported, and the
// names still unanswered are listed in Stats.Inconclusive. Without it the
// names are listed but not retried.
func TestRunRetryInconclusive(t *testing.T) {
	entries := []string{"ok1", "gone1", "flaky-ok1", "flaky-ok2", "flaky-gone1", "flaky-down1", "flaky-down2"}
	run := func(retry bool) (*Event, []string, *sync.Map) {
		calls := &sync.Map{}
		cfg := Config{
			Domain: "example.com", Entries: entries, Concurrency: 3, Timeout: time.Second,
			Simulate: true, Attempts: 1, RetryInconclusive: retry, ListInconclusive: true, resolveHook: retryHook(calls),
		}
		events := make(chan Event, 64)
		go Run(context.Background(), cfg, events)
		var done *Event
		var found []string
		for ev := range events {
			switch ev.Kind {
			case EventResult:
				found = append(found, ev.Result.Subdomain)
			case EventError:
				t.Errorf("unexpected error: %s", ev.Message)
			case EventDone:
				e := ev
				done = &e
			}
		}
		if done == nil {
			t.Fatal("no EventDone received")
		}
		sort.Strings(found)
		return done, found, calls
	}

	done, found, calls := run(true)
	st := done.Stats
	if want := []string{"flaky-ok1.example.com", "flaky-ok2.example.com", "ok1.example.com"}; !slices.Equal(found, want) {
		t.Errorf("results = %v, want %v", found, want)
	}
	if st.Found != 3 || st.NXDomain != 2 || st.Timeout != 2 || st.Retried != 5 || st.Recovered != 3 {
		t.Errorf("stats = found %d nxdomain %d timeout %d retried %d recovered %d, want 3 2 2 5 3",
			st.Found, st.NXDomain, st.Timeout, st.Retried, st.Recovered)
	}
	if done.Found != 3 || st.Sum() != done.Processed || done.Processed != int64(len(entries)) {
		t.Errorf("found %d, sum %d, processed %d: counts must still add up to the names tested", done.Found, st.Sum(), done.Processed)
	}
	if want := []string{"flaky-down1.example.com", "flaky-down2.example.com"}; !slices.Equal(st.Inconclusive, want) {
		t.Errorf("Inconclusive = %v, want %v", st.Inconclusive, want)
	}
	if n, _ := calls.Load("ok1.example.com"); n.(*atomic.Int64).Load() != 1 {
		t.Error("a name that answered the first time was looked up again")
	}

	done, found, _ = run(false)
	st = done.Stats
	if len(found) != 1 || st.Timeout != 5 || st.Retried != 0 || st.Recovered != 0 || len(st.Inconclusive) != 5 {
		t.Errorf("without RetryInconclusive: results %v, timeout %d, retried %d, recovered %d, inconclusive %v",
			found, st.Timeout, st.Retried, st.Recovered, st.Inconclusive)
	}
}

// TestRunRetryInconclusiveSkippedAfterAbort: the retry pass does not run once
// the reliability guard has aborted the scan; the resolver is failing.
func TestRunRetryInconclusiveSkippedAfterAbort(t *testing.T) {
	cfg := Config{
		Domain: "example.com", Entries: makeEntries(reliabilityMinJobs + 50), Concurrency: 4,
		Timeout: time.Second, Simulate: true, Attempts: 1, RetryInconclusive: true, ListInconclusive: true,
		resolveHook: hookOutcome(dns.OutcomeTimeout),
	}
	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)
	done, errs, _ := collect(events)
	if len(errs) == 0 || done == nil || !done.Stats.Aborted {
		t.Fatalf("expected a reliability abort, got errs %d done %+v", len(errs), done)
	}
	if done.Stats.Retried != 0 {
		t.Errorf("Retried = %d after an abort, want 0", done.Stats.Retried)
	}
	if int64(len(done.Stats.Inconclusive)) != done.Stats.Timeout {
		t.Errorf("Inconclusive lists %d names, want the %d timeouts", len(done.Stats.Inconclusive), done.Stats.Timeout)
	}
}

// TestRunReliabilityGuardAborts injects a high timeout rate and asserts the
// guard emits EventError, names the failure rate, and cancels the scan.
func TestRunReliabilityGuardAborts(t *testing.T) {
	n := reliabilityMinJobs + 50
	cfg := Config{
		Domain:      "example.com",
		Entries:     makeEntries(n),
		Concurrency: 4,
		Timeout:     time.Second,
		Simulate:    true,
		Attempts:    1,
		Rate:        0,
		resolveHook: hookOutcome(dns.OutcomeTimeout),
	}

	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)
	done, errs, _ := collect(events)

	if len(errs) == 0 {
		t.Fatal("expected EventError from reliability guard")
	}
	msg := errs[0].Message
	if !strings.Contains(msg, "aborting scan") {
		t.Errorf("error message %q: want aborting scan", msg)
	}
	if !strings.Contains(msg, "timeout/refused/other") {
		t.Errorf("error message %q: want failure classes", msg)
	}
	if got := Render(msg, FlagName); !strings.Contains(got, "-t 4") || !strings.Contains(got, "-rate 0") {
		t.Errorf("error message %q: want configured -t and -rate once rendered for the CLI", got)
	}
	if done == nil {
		t.Fatal("no EventDone received after abort")
	}
	if done.Stats.Sum() != done.Processed {
		t.Errorf("stats sum %d != processed %d: %+v", done.Stats.Sum(), done.Processed, done.Stats)
	}
	if done.Stats.Timeout == 0 {
		t.Error("expected timeout counter to be populated")
	}
}

// TestRunReliabilityGuardNoAbort keeps scanning after the warning.
func TestRunReliabilityGuardNoAbort(t *testing.T) {
	n := reliabilityMinJobs + 50
	cfg := Config{
		Domain:      "example.com",
		Entries:     makeEntries(n),
		Concurrency: 8,
		Timeout:     time.Second,
		Simulate:    true,
		Attempts:    1,
		NoAbort:     true,
		resolveHook: hookOutcome(dns.OutcomeRefused),
	}

	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)
	done, errs, _ := collect(events)

	if len(errs) == 0 {
		t.Fatal("expected warning EventError from reliability guard")
	}
	if !strings.Contains(errs[0].Message, "warning") {
		t.Errorf("error message %q: want warning", errs[0].Message)
	}
	if done == nil {
		t.Fatal("no EventDone received")
	}
	if done.Processed != int64(n) {
		t.Errorf("NoAbort should finish all %d jobs, processed %d", n, done.Processed)
	}
	if done.Stats.Sum() != done.Processed {
		t.Errorf("stats sum %d != processed %d: %+v", done.Stats.Sum(), done.Processed, done.Stats)
	}
	if done.Stats.Refused != int64(n) {
		t.Errorf("Refused = %d, want %d", done.Stats.Refused, n)
	}
}

func TestRecursionCeiling(t *testing.T) {
	got := RecursionCeiling(10000, 3)
	if got < 1e12 {
		t.Fatalf("ceiling(10000,3) = %g, want >= 1e12", got)
	}
	if RecursionCeiling(0, 3) != 0 || RecursionCeiling(5, 0) != 0 {
		t.Fatal("empty inputs should be 0")
	}
	if RecursionCeiling(1, 4) != 4 {
		t.Fatalf("ceiling(1,4) = %g, want 4", RecursionCeiling(1, 4))
	}
}

// TestRunDeadlineStopsAdmission covers #190: once the -max-duration budget
// runs out no new name is looked up, the lookup in flight finishes, the rest
// are counted as skipped, and the scan still ends with one EventDone.
func TestRunDeadlineStopsAdmission(t *testing.T) {
	for _, c := range []struct {
		name          string
		budget        time.Duration
		wantProcessed int64
	}{
		{name: "already past", budget: -time.Second, wantProcessed: 0},
		{name: "runs out mid-scan", budget: 500 * time.Millisecond, wantProcessed: 5},
	} {
		t.Run(c.name, func(t *testing.T) {
			deadline := time.Now().Add(c.budget)
			var lookups atomic.Int64
			cfg := Config{
				Domain: "example.com", Entries: makeEntries(50), Concurrency: 1,
				Timeout: time.Second, Simulate: true, Attempts: 1, Types: []string{"A"}, Deadline: deadline,
				resolveHook: func(context.Context, string) ([]dns.Record, dns.Outcome) {
					if lookups.Add(1) == 5 {
						// The budget runs out during the fifth lookup.
						time.Sleep(time.Until(deadline) + 20*time.Millisecond)
					}
					return nil, dns.OutcomeNXDomain
				},
			}
			events := make(chan Event, 64)
			go Run(context.Background(), cfg, events)
			var dones int
			var done Event
			var notice string
			for ev := range events {
				switch ev.Kind {
				case EventNotice:
					if ev.Notice == NoticeCap {
						notice = ev.Message
					}
				case EventDone:
					dones++
					done = ev
				case EventError:
					t.Fatalf("unexpected error: %s", ev.Message)
				}
			}
			if dones != 1 {
				t.Fatalf("%d done events, want 1", dones)
			}
			if done.Processed != c.wantProcessed || done.Stats.Skipped != 50-c.wantProcessed || !done.Stats.Expired {
				t.Errorf("processed %d, skipped %d, expired %v; want %d, %d, true",
					done.Processed, done.Stats.Skipped, done.Stats.Expired, c.wantProcessed, 50-c.wantProcessed)
			}
			if done.Total != c.wantProcessed {
				t.Errorf("total %d, want %d: skipped names are not part of it", done.Total, c.wantProcessed)
			}
			// What a resume repeats is every lookup at or past RootDone (#341).
			if r := done.Stats.Repeat; done.Stats.RootDone+r.Processed != done.Processed || r.Processed != r.NXDomain {
				t.Errorf("RootDone %d, repeat %+v: want RootDone plus the repeated lookups to be the %d processed", done.Stats.RootDone, r, done.Processed)
			}
			if !strings.Contains(notice, "time budget reached ({max_duration})") {
				t.Errorf("notice %q, want the time budget named", notice)
			}
			if untested := strings.Contains(notice, "before any name was tested"); untested != (c.wantProcessed == 0) {
				t.Errorf("notice %q: says no name was tested %v, want %v (#340)", notice, untested, c.wantProcessed == 0)
			}
			if v, reason := done.Stats.Verdict(false); v != VerdictDegraded || !strings.Contains(reason, "{max_duration}") {
				t.Errorf("verdict %s (%s), want degraded naming the time budget", v, reason)
			}
		})
	}
}

// TestRunDeadlineBoundsRateWaits covers #460: under a low -rate every worker
// is parked in the limiter when the budget runs out. None of them may send
// after it: the scan ends close to the deadline, and the names that never got
// a slot are skipped, not tested.
func TestRunDeadlineBoundsRateWaits(t *testing.T) {
	const entries = 200
	start := time.Now()
	cfg := Config{
		Domain: "example.com", Entries: makeEntries(entries), Concurrency: 50,
		Timeout: time.Second, Simulate: true, Attempts: 1, Types: []string{"A"},
		Rate: 10, Deadline: start.Add(300 * time.Millisecond),
		resolveHook: func(context.Context, string) ([]dns.Record, dns.Outcome) {
			return nil, dns.OutcomeNXDomain
		},
	}
	events := make(chan Event, 256)
	go Run(context.Background(), cfg, events)
	done, errs, _ := collect(events)
	if len(errs) > 0 || done == nil {
		t.Fatalf("errors %v, done %v", errs, done)
	}
	// Unbounded, the 50 parked workers alone would take 5 s at 10/s.
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("scan took %v for a 300ms budget at -rate 10", elapsed)
	}
	if done.Processed > 4 || done.Processed+done.Stats.Skipped != entries || !done.Stats.Expired {
		t.Errorf("processed %d, skipped %d, expired %v; want at most 4 tested and the rest of %d skipped",
			done.Processed, done.Stats.Skipped, done.Stats.Expired, entries)
	}
}

func TestRunMaxQueriesStopsAdmission(t *testing.T) {
	cfg := Config{
		Domain:      "example.com",
		Entries:     makeEntries(50),
		Concurrency: 4,
		Timeout:     time.Second,
		Simulate:    true,
		HitRate:     0,
		Attempts:    1,
		MaxQueries:  10,
	}
	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)

	var done *Event
	var capMsg string
	for ev := range events {
		switch ev.Kind {
		case EventNotice:
			if strings.Contains(ev.Message, "query cap reached") {
				capMsg = ev.Message
			}
		case EventDone:
			e := ev
			done = &e
		case EventError:
			t.Fatalf("unexpected error: %s", ev.Message)
		}
	}
	if done == nil {
		t.Fatal("no EventDone")
	}
	if done.Processed != 10 || done.Total != 10 {
		t.Errorf("Processed/Total = %d/%d, want 10/10", done.Processed, done.Total)
	}
	if capMsg == "" || !strings.Contains(capMsg, "skipped 40") {
		t.Errorf("cap event %q: want skipped 40", capMsg)
	}
}

func TestRunRecursionCeilingRefuse(t *testing.T) {
	cfg := Config{
		Domain:      "example.com",
		Entries:     makeEntries(100),
		Concurrency: 1,
		Timeout:     time.Second,
		Simulate:    true,
		Attempts:    1,
		Recursive:   true,
		Depth:       4,
	}
	events := make(chan Event, 8)
	go Run(context.Background(), cfg, events)
	done, errs, _ := collect(events)
	if len(errs) == 0 {
		t.Fatal("expected refusal EventError")
	}
	if !strings.Contains(errs[0].Message, "refusing to start") {
		t.Errorf("message %q", errs[0].Message)
	}
	if done == nil || !done.Stopped {
		t.Errorf("refused scan: final event %+v, want EventDone with Stopped (#99)", done)
	}
}

func TestRunRecursionCeilingForceAllows(t *testing.T) {
	cfg := Config{
		Domain:      "example.com",
		Entries:     makeEntries(100),
		Concurrency: 4,
		Timeout:     time.Second,
		Simulate:    true,
		HitRate:     0,
		Attempts:    1,
		Recursive:   true,
		Depth:       4,
		Force:       true,
	}
	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)
	done, errs, _ := collect(events)
	if len(errs) != 0 {
		t.Fatalf("unexpected error: %s", errs[0].Message)
	}
	if done == nil {
		t.Fatal("no EventDone")
	}
	if done.Processed != 100 {
		t.Errorf("Processed = %d, want 100 (no expansion at hit-rate 0)", done.Processed)
	}
}

// TestRunInterruptDuringPreflightIsSilent: Ctrl+C while the preflight lookup is
// in flight must not be reported as a resolver failure.
func TestRunInterruptDuringPreflightIsSilent(t *testing.T) {
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	addr := pc.LocalAddr().String()
	cfg := Config{
		Domain:      "example.com",
		Entries:     []string{"www"},
		Concurrency: 1,
		Timeout:     5 * time.Second, // the black hole never answers; cancel first
		Attempts:    1,
		Types:       []string{"A"},
		DNSServer:   addr,
		Resolver:    dns.NewResolver(5*time.Second, addr),
	}
	ctx, cancel := context.WithCancel(context.Background())
	events := make(chan Event, 8)
	go Run(ctx, cfg, events)
	time.AfterFunc(100*time.Millisecond, cancel)
	_, errs, _ := collect(events)
	if len(errs) != 0 {
		t.Fatalf("interrupt reported as error: %q", errs[0].Message)
	}
}

func TestRunPreflightFailsOnBlackHole(t *testing.T) {
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	addr := pc.LocalAddr().String()
	timeout := 80 * time.Millisecond
	cfg := Config{
		Domain:      "example.com",
		Entries:     []string{"www"},
		Concurrency: 1,
		Timeout:     timeout,
		Attempts:    1,
		Types:       []string{"A"},
		DNSServer:   addr,
		Resolver:    dns.NewResolver(timeout, addr),
	}
	events := make(chan Event, 8)
	go Run(context.Background(), cfg, events)
	done, errs, _ := collect(events)
	if len(errs) == 0 {
		t.Fatal("expected preflight EventError")
	}
	if !strings.Contains(errs[0].Message, "preflight") || !strings.Contains(errs[0].Message, addr) {
		t.Errorf("message %q: want preflight and resolver addr", errs[0].Message)
	}
	if done == nil || !done.Stopped {
		t.Errorf("failed preflight: final event %+v, want EventDone with Stopped (#99)", done)
	}
}

func TestFingerprintMatch(t *testing.T) {
	recs := []dns.Record{{Type: "A", Value: "192.0.2.99"}, {Type: "AAAA", Value: "::1"}}
	fp := newFingerprint(recs)
	if covered, _ := fp.match([]dns.Record{{Type: "A", Value: "192.0.2.99"}}); !covered {
		t.Error("A-only should be covered by an A+AAAA fingerprint")
	}
	if covered, overlaps := fp.match([]dns.Record{{Type: "A", Value: "192.0.2.1"}}); covered || overlaps {
		t.Error("different IP must not match")
	}
	if covered, overlaps := fp.match([]dns.Record{{Type: "A", Value: "192.0.2.99"}, {Type: "A", Value: "192.0.2.1"}}); covered || !overlaps {
		t.Error("partial match must be an overlap, not covered")
	}
	if covered, _ := newFingerprint(nil).match(recs); covered {
		t.Error("empty fingerprint must not filter")
	}
}

// TestRunRotatingPoolWildcardFiltered covers #48: a wildcard that answers
// from a rotating pool of 8 addresses is filtered under -force (at least 95%
// of wildcard names), and real names with their own addresses are all kept.
func TestRunRotatingPoolWildcardFiltered(t *testing.T) {
	var next atomic.Uint32
	realIPs := map[string][4]byte{}
	var entries []string
	for i := 0; i < 5; i++ {
		name := fmt.Sprintf("real%d", i)
		entries = append(entries, name)
		realIPs[name+".example.com"] = [4]byte{198, 51, 100, byte(i + 1)}
	}
	for i := 0; i < 50; i++ {
		entries = append(entries, fmt.Sprintf("w%d", i))
	}
	addr, stop := startUDPDNSAction(t, func(name string) dnsAction {
		if ip, ok := realIPs[name]; ok {
			return dnsAction{ip: ip, hit: true}
		}
		if strings.HasSuffix(name, ".example.com") {
			n := next.Add(1)
			return dnsAction{ip: [4]byte{203, 0, 113, byte(n%8 + 1)}, hit: true}
		}
		return dnsAction{}
	})
	defer stop()

	cfg := Config{
		Domain:      "example.com",
		Entries:     entries,
		Concurrency: 4,
		Timeout:     time.Second,
		Attempts:    1,
		Force:       true,
		Types:       []string{"A"},
		Resolver:    dns.NewResolver(time.Second, addr),
		DNSServer:   addr,
	}
	events := make(chan Event, 256)
	go Run(context.Background(), cfg, events)
	found := map[string]bool{}
	var done *Event
	for ev := range events {
		switch ev.Kind {
		case EventResult:
			found[ev.Result.Subdomain] = true
		case EventDone:
			e := ev
			done = &e
		case EventError:
			t.Fatalf("unexpected error: %s", ev.Message)
		}
	}
	if done == nil {
		t.Fatal("no EventDone")
	}
	for name := range realIPs {
		if !found[name] {
			t.Errorf("real name %s was filtered", name)
		}
	}
	leaked := len(found) - len(realIPs)
	if filtered := 50 - leaked; filtered*100 < 50*95 {
		t.Errorf("filtered %d/50 rotating-pool wildcard answers, want >= 95%%; stats=%+v", filtered, done.Stats)
	}
}

// dnsAction tells startUDPDNSAction how to answer one query.
type dnsAction struct {
	ip       [4]byte
	hit      bool // the name exists, with an A record of ip
	drop     bool // never answer (the client times out)
	servFail bool // answer SERVFAIL
}

func startUDPDNS(t *testing.T, handle func(name string, qtype uint16) ([4]byte, bool)) (addr string, stop func()) {
	t.Helper()
	return startUDPDNSAction(t, func(name string) dnsAction {
		ip, hit := handle(name, 1)
		return dnsAction{ip: ip, hit: hit}
	})
}

// startUDPDNSAction runs a dnstest server (#67) that answers one query at a
// time, so a handler that sleeps throttles it like a rate-limited resolver.
// Names without a hit are NXDOMAIN; a hit name answers A with ip and NODATA
// for other types. The server stops on test cleanup; stop is kept for callers.
func startUDPDNSAction(t testing.TB, handle func(name string) dnsAction) (addr string, stop func()) {
	t.Helper()
	srv := dnstest.StartWith(t, dnstest.Options{Serial: true}, func(q dnstest.Query) dnstest.Reply {
		act := handle(q.Name)
		switch {
		case act.drop:
			return dnstest.Dropped
		case act.servFail:
			return dnstest.ServFail
		case !act.hit:
			return dnstest.NXDomain
		case q.Type == dnsmessage.TypeA:
			return dnstest.Reply{A: []string{netip.AddrFrom4(act.ip).String()}}
		}
		return dnstest.Reply{}
	})
	return srv.Addr, func() {}
}

func isProbeLabel(name, parent string) bool {
	suffix := "." + parent
	if !strings.HasSuffix(name, suffix) {
		return false
	}
	label := strings.TrimSuffix(name, suffix)
	if strings.Contains(label, ".") || len(label) != 32 {
		return false
	}
	for _, c := range label {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func TestRunWildcardFingerprintFilters(t *testing.T) {
	wild := [4]byte{192, 0, 2, 99}
	addr, stop := startUDPDNS(t, func(string, uint16) ([4]byte, bool) {
		return wild, true
	})
	defer stop()

	cfg := Config{
		Domain:      "example.com",
		Entries:     []string{"www", "mail", "api"},
		Concurrency: 2,
		Timeout:     time.Second,
		Attempts:    1,
		Force:       true,
		Types:       []string{"A"},
		Resolver:    dns.NewResolver(time.Second, addr),
		DNSServer:   addr,
	}
	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)
	done, errs, results := collect(events)

	if done == nil {
		t.Fatal("no EventDone")
	}
	for _, e := range errs {
		t.Fatalf("unexpected error: %s", e.Message)
	}
	if results != 0 {
		t.Errorf("result events = %d, want 0 (all wildcard-filtered)", results)
	}
	if done.Found != 0 {
		t.Errorf("Found = %d, want 0", done.Found)
	}
	if done.Stats.WildcardFiltered != 3 {
		t.Errorf("WildcardFiltered = %d, want 3; stats=%+v", done.Stats.WildcardFiltered, done.Stats)
	}
	if done.Stats.Sum() != done.Processed {
		t.Errorf("stats sum %d != processed %d", done.Stats.Sum(), done.Processed)
	}
}

func TestRunWildcardBranchSkipsExpansion(t *testing.T) {
	realIP := [4]byte{192, 0, 2, 1}
	wildIP := [4]byte{192, 0, 2, 99}
	addr, stop := startUDPDNS(t, func(name string, _ uint16) ([4]byte, bool) {
		switch {
		case name == "unique.example.com":
			return realIP, true
		case isProbeLabel(name, "unique.example.com"):
			return wildIP, true
		default:
			return [4]byte{}, false
		}
	})
	defer stop()

	cfg := Config{
		Domain:      "example.com",
		Entries:     []string{"unique", "www"},
		Concurrency: 2,
		Timeout:     time.Second,
		Attempts:    1,
		Types:       []string{"A"},
		Recursive:   true,
		Depth:       2,
		Resolver:    dns.NewResolver(time.Second, addr),
		DNSServer:   addr,
	}
	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)

	var done *Event
	var wildMsgs []string
	results := 0
	for ev := range events {
		switch ev.Kind {
		case EventResult:
			results++
		case EventNotice:
			wildMsgs = append(wildMsgs, ev.Message)
		case EventDone:
			e := ev
			done = &e
		case EventError:
			t.Fatalf("unexpected error: %s", ev.Message)
		}
	}
	if done == nil {
		t.Fatal("no EventDone")
	}
	if results != 1 || done.Found != 1 {
		t.Errorf("found results=%d Found=%d, want 1", results, done.Found)
	}
	if done.Total != 2 {
		t.Errorf("Total = %d, want 2 (wildcard branch must not expand)", done.Total)
	}
	skip := false
	for _, m := range wildMsgs {
		if strings.Contains(m, "unique.example.com") && strings.Contains(m, "skipping recursive expansion") {
			skip = true
		}
	}
	if !skip {
		t.Errorf("expected skip-expansion event, got %v", wildMsgs)
	}
}

// TestRunWildcardProbeFailureAtRoot covers #47 at the root: probes that time
// out or SERVFAIL abort the scan instead of reading as "no wildcard", and
// -force scans anyway with a warning.
func TestRunWildcardProbeFailureAtRoot(t *testing.T) {
	for _, tc := range []struct {
		name string
		act  dnsAction
	}{
		{"timeout", dnsAction{drop: true}},
		{"servfail", dnsAction{servFail: true}},
	} {
		for _, force := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/force=%v", tc.name, force), func(t *testing.T) {
				addr, stop := startUDPDNSAction(t, func(name string) dnsAction {
					switch {
					case name == "www.example.com":
						return dnsAction{ip: [4]byte{192, 0, 2, 1}, hit: true}
					case isProbeLabel(name, "example.com"):
						return tc.act
					}
					return dnsAction{}
				})
				defer stop()

				timeout := 100 * time.Millisecond
				cfg := Config{
					Domain:      "example.com",
					Entries:     []string{"www", "mail"},
					Concurrency: 2,
					Timeout:     timeout,
					Attempts:    2,
					Force:       force,
					Types:       []string{"A"},
					Resolver:    dns.NewResolver(timeout, addr),
					DNSServer:   addr,
				}
				events := make(chan Event, 64)
				go Run(context.Background(), cfg, events)
				var errs, notices []string
				results := 0
				for ev := range events {
					switch ev.Kind {
					case EventResult:
						results++
					case EventError:
						errs = append(errs, ev.Message)
					case EventNotice:
						notices = append(notices, ev.Message)
					}
				}

				if !force {
					if len(errs) != 1 || !strings.Contains(errs[0], "wildcard detection failed") {
						t.Fatalf("errors = %v, want one wildcard-detection failure", errs)
					}
					if results != 0 {
						t.Fatalf("results = %d, want 0 (scan must not start)", results)
					}
					return
				}
				if len(errs) != 0 {
					t.Fatalf("unexpected errors under -force: %v", errs)
				}
				if results != 1 {
					t.Fatalf("results = %d, want 1", results)
				}
				warned := false
				for _, m := range notices {
					warned = warned || strings.Contains(m, "without wildcard filtering")
				}
				if !warned {
					t.Fatalf("notices = %v, want a without-filtering warning", notices)
				}
			})
		}
	}
}

// TestRunWildcardProbeFailureInRecursion is the #47 repro: *.dev.example.com
// is a wildcard whose probe queries are dropped. The branch must be skipped,
// not expanded into one bogus result per wordlist entry.
func TestRunWildcardProbeFailureInRecursion(t *testing.T) {
	entries := []string{"dev"}
	for i := 0; i < 30; i++ {
		entries = append(entries, fmt.Sprintf("w%d", i))
	}
	addr, stop := startUDPDNSAction(t, func(name string) dnsAction {
		switch {
		case isProbeLabel(name, "dev.example.com"):
			return dnsAction{drop: true}
		case name == "dev.example.com", strings.HasSuffix(name, ".dev.example.com"):
			return dnsAction{ip: [4]byte{192, 0, 2, 7}, hit: true}
		}
		return dnsAction{}
	})
	defer stop()

	timeout := 100 * time.Millisecond
	cfg := Config{
		Domain:      "example.com",
		Entries:     entries,
		Concurrency: 4,
		Timeout:     timeout,
		Attempts:    1,
		Types:       []string{"A"},
		Recursive:   true,
		Depth:       2,
		Resolver:    dns.NewResolver(timeout, addr),
		DNSServer:   addr,
	}
	events := make(chan Event, 256)
	go Run(context.Background(), cfg, events)
	var notices []string
	var done *Event
	results := 0
	for ev := range events {
		switch ev.Kind {
		case EventResult:
			results++
		case EventNotice:
			notices = append(notices, ev.Message)
		case EventError:
			t.Fatalf("unexpected error: %s", ev.Message)
		case EventDone:
			done = &ev
		}
	}
	if results != 1 {
		t.Fatalf("results = %d, want 1 (dev only; the unverified branch must not expand)", results)
	}
	// #568: the untested branch is counted, and the verdict says so.
	if done == nil || done.Stats.BranchesSkipped != 1 {
		t.Fatalf("done %+v, want BranchesSkipped 1", done)
	}
	if v, reason := done.Stats.Verdict(false); v != VerdictDegraded {
		t.Errorf("verdict %s (%s), want degraded", v, reason)
	}
	skipped := false
	for _, m := range notices {
		skipped = skipped || (strings.Contains(m, "dev.example.com") && strings.Contains(m, "wildcard check failed"))
	}
	if !skipped {
		t.Fatalf("notices = %v, want a skip notice for dev.example.com", notices)
	}
}

// TestRunForceUnfilteredDegrades covers #568: with Force, a root wildcard
// check that fails lets the scan run without filtering. That was only a
// notice; the verdict now says the results may hold wildcard answers.
func TestRunForceUnfilteredDegrades(t *testing.T) {
	addr, stop := startUDPDNSAction(t, func(name string) dnsAction {
		if isProbeLabel(name, "example.com") {
			return dnsAction{drop: true}
		}
		return dnsAction{ip: [4]byte{192, 0, 2, 7}, hit: name == "example.com" || name == "www.example.com"}
	})
	defer stop()
	timeout := 100 * time.Millisecond
	cfg := Config{
		Domain: "example.com", Entries: []string{"www", "mail"}, Concurrency: 2,
		Timeout: timeout, Attempts: 1, Types: []string{"A"}, Force: true,
		Resolver: dns.NewResolver(timeout, addr), DNSServer: addr,
	}
	events := make(chan Event, 64)
	go Run(t.Context(), cfg, events)
	done, _, _ := collect(events)
	if done == nil || !done.Stats.Unfiltered {
		t.Fatalf("done %+v, want Unfiltered", done)
	}
	if v, reason := done.Stats.Verdict(false); v != VerdictDegraded || !strings.Contains(reason, "without wildcard filtering") {
		t.Errorf("verdict %s (%s), want degraded: no wildcard filtering", v, reason)
	}
}

// TestRunMaxQueriesRecursiveCountsSkipped covers #51: once the cap is reached,
// children of found parents are counted as skipped without being built or
// recorded, and the totals stay exact.
func TestRunMaxQueriesRecursiveCountsSkipped(t *testing.T) {
	cfg := Config{
		Domain:      "example.com",
		Entries:     makeEntries(1000),
		Concurrency: 8,
		Timeout:     time.Second,
		Simulate:    true,
		HitRate:     100,
		Attempts:    1,
		Recursive:   true,
		Depth:       3,
		MaxQueries:  50,
	}
	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)

	var done *Event
	var capMsg string
	for ev := range events {
		switch ev.Kind {
		case EventNotice:
			if strings.Contains(ev.Message, "query cap reached") {
				capMsg = ev.Message
			}
		case EventDone:
			e := ev
			done = &e
		case EventError:
			t.Fatalf("unexpected error: %s", ev.Message)
		}
	}
	if done == nil {
		t.Fatal("no EventDone")
	}
	if done.Processed != 50 || done.Total != 50 {
		t.Errorf("Processed/Total = %d/%d, want 50/50", done.Processed, done.Total)
	}
	// 950 unadmitted depth-1 names plus 1000 children for each of the 50
	// found parents.
	if want := "skipped 50950"; !strings.Contains(capMsg, want) {
		t.Errorf("cap event %q: want %q", capMsg, want)
	}
}

// BenchmarkRun1M guards against dispatcher overhead growing faster than
// linearly with wordlist size (#49).
func BenchmarkRun1M(b *testing.B) {
	entries := makeEntries(1_000_000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cfg := Config{
			Domain:      "example.com",
			Entries:     entries,
			Concurrency: 50,
			Timeout:     time.Second,
			Simulate:    true,
			HitRate:     0,
			Attempts:    1,
		}
		events := make(chan Event, 64)
		go Run(context.Background(), cfg, events)
		for range events {
		}
	}
}

// TestRunPreflightRetries covers #57: a dropped first preflight query fails a
// one-attempt scan but not one with -attempts 2.
func TestRunPreflightRetries(t *testing.T) {
	for _, attempts := range []int{1, 2} {
		t.Run(fmt.Sprintf("attempts=%d", attempts), func(t *testing.T) {
			var apexQueries atomic.Int32
			addr, stop := startUDPDNSAction(t, func(name string) dnsAction {
				if name == "example.com" && apexQueries.Add(1) == 1 {
					return dnsAction{drop: true}
				}
				return dnsAction{}
			})
			defer stop()

			timeout := 150 * time.Millisecond
			cfg := Config{
				Domain:      "example.com",
				Entries:     []string{"www"},
				Concurrency: 1,
				Timeout:     timeout,
				Attempts:    attempts,
				Types:       []string{"A"},
				Resolver:    dns.NewResolver(timeout, addr),
				DNSServer:   addr,
			}
			events := make(chan Event, 16)
			go Run(context.Background(), cfg, events)
			done, errs, _ := collect(events)

			if attempts == 1 {
				if len(errs) != 1 || !strings.Contains(errs[0].Message, "failed preflight") || !errs[0].Preflight {
					t.Fatalf("errors = %v, want a preflight failure marked Preflight (#530)", errs)
				}
				return
			}
			if len(errs) != 0 {
				t.Fatalf("unexpected errors: %v", errs)
			}
			if done == nil || done.Processed != 1 {
				t.Fatalf("done = %+v, want one processed job", done)
			}
		})
	}
}

// TestWorkerCountCapped covers #58: a huge -t never spawns more workers than
// the scan has jobs.
func TestWorkerCountCapped(t *testing.T) {
	for _, tc := range []struct {
		cfg   Config
		depth int
		want  int
	}{
		{Config{Concurrency: 5_000_000, Entries: makeEntries(8)}, 1, 8},
		{Config{Concurrency: 100, Entries: makeEntries(8), Recursive: true}, 2, 72},
		{Config{Concurrency: 100, Entries: makeEntries(1000), MaxQueries: 10}, 1, 10},
		{Config{Concurrency: 4, Entries: makeEntries(1000)}, 1, 4},
		{Config{Concurrency: 4}, 1, 1},
	} {
		if got := workerCount(tc.cfg, tc.depth); got != tc.want {
			t.Errorf("workerCount(t=%d, n=%d, rec=%v, depth=%d, max=%d) = %d, want %d",
				tc.cfg.Concurrency, len(tc.cfg.Entries), tc.cfg.Recursive, tc.depth, tc.cfg.MaxQueries, got, tc.want)
		}
	}
}

// TestNoticesCarryKind covers #68: notices are machine-readable by kind.
func TestNoticesCarryKind(t *testing.T) {
	cfg := Config{
		Domain:      "example.com",
		Entries:     makeEntries(20),
		Concurrency: 2,
		Timeout:     time.Second,
		Simulate:    true,
		HitRate:     100,
		Attempts:    1,
		Recursive:   true,
		Depth:       2,
		MaxQueries:  5,
	}
	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)
	kinds := map[NoticeKind]bool{}
	for ev := range events {
		if ev.Kind == EventNotice {
			kinds[ev.Notice] = true
		}
	}
	for _, k := range []NoticeKind{NoticeCeiling, NoticeCap} {
		if !kinds[k] {
			t.Errorf("no %s notice; got %v", k, kinds)
		}
	}
}

// TestRunAlwaysEndsWithOneDone covers #99: every early exit ends with
// exactly one EventDone, marked Stopped, as the last event.
func TestRunAlwaysEndsWithOneDone(t *testing.T) {
	drop, stopDrop := startUDPDNSAction(t, func(string) dnsAction { return dnsAction{drop: true} })
	defer stopDrop()
	wildcard, stopWild := startUDPDNSAction(t, func(string) dnsAction { return dnsAction{ip: [4]byte{192, 0, 2, 1}, hit: true} })
	defer stopWild()
	flakyProbes, stopFlaky := startUDPDNSAction(t, func(name string) dnsAction {
		if name == "example.com" {
			return dnsAction{ip: [4]byte{192, 0, 2, 1}, hit: true}
		}
		return dnsAction{servFail: true}
	})
	defer stopFlaky()
	live := func(server string) Config {
		return Config{Domain: "example.com", Entries: makeEntries(5), Concurrency: 2, Timeout: 100 * time.Millisecond,
			Attempts: 1, Types: []string{"A"}, DNSServer: server, Resolver: dns.NewResolver(100*time.Millisecond, server)}
	}
	cases := map[string]struct {
		cfg       Config
		cancelIn  time.Duration
		wantError bool
	}{
		"out of scope":      {cfg: Config{Domain: "example.com", Entries: makeEntries(5), Simulate: true, HitRate: 50, Exclude: []string{"example.com"}}, wantError: true},
		"recursion ceiling": {cfg: Config{Domain: "example.com", Entries: makeEntries(1000), Simulate: true, HitRate: 50, Recursive: true, Depth: 4}, wantError: true},
		"failed preflight":  {cfg: live(drop), wantError: true},
		"wildcard check":    {cfg: live(flakyProbes), wantError: true},
		"wildcard zone":     {cfg: live(wildcard), wantError: true},
		"cancelled": {cfg: func() Config {
			c := live(drop)
			c.Timeout, c.Resolver = 5*time.Second, dns.NewResolver(5*time.Second, drop)
			return c
		}(), cancelIn: 50 * time.Millisecond},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if c.cancelIn > 0 {
				time.AfterFunc(c.cancelIn, cancel)
			}
			events := make(chan Event, 64)
			go Run(ctx, c.cfg, events)
			var all []Event
			for ev := range events {
				all = append(all, ev)
			}
			dones := 0
			sawError := false
			for _, ev := range all {
				dones += map[bool]int{true: 1}[ev.Kind == EventDone]
				sawError = sawError || ev.Kind == EventError
			}
			last := all[len(all)-1]
			if dones != 1 || last.Kind != EventDone || !last.Stopped {
				t.Fatalf("%d EventDone, last event %+v; want exactly one, last, with Stopped", dones, last)
			}
			if sawError != c.wantError {
				t.Errorf("EventError seen %v, want %v", sawError, c.wantError)
			}
		})
	}
}

// TestRunStatesFatalAndFailed covers #308: the engine says on each EventError
// whether it was fatal and on EventDone whether the scan failed, so the front
// ends do not work it out from the errors they saw and their own NoAbort.
func TestRunStatesFatalAndFailed(t *testing.T) {
	failing := func(noAbort bool) Config {
		return Config{
			Domain: "example.com", Entries: makeEntries(reliabilityMinJobs + 50), Concurrency: 4,
			Timeout: time.Second, Simulate: true, Attempts: 1, NoAbort: noAbort,
			resolveHook: hookOutcome(dns.OutcomeTimeout),
		}
	}
	clean := Config{Domain: "example.com", Entries: makeEntries(5), Concurrency: 2, Timeout: time.Second, Simulate: true, HitRate: 50}
	outOfScope := clean
	outOfScope.Exclude = []string{"example.com"}

	cases := map[string]struct {
		cfg       Config
		cancelled bool // ctx is cancelled before the scan starts
		wantErrs  bool
		wantFatal bool // of every EventError
		stopped   bool
		aborted   bool
		failed    bool
	}{
		"completed clean":                    {cfg: clean},
		"stopped before candidates by error": {cfg: outOfScope, wantErrs: true, wantFatal: true, stopped: true, failed: true},
		"reliability abort":                  {cfg: failing(false), wantErrs: true, wantFatal: true, aborted: true, failed: true},
		"reliability warning under NoAbort":  {cfg: failing(true), wantErrs: true},
		"cancelled":                          {cfg: clean, cancelled: true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if c.cancelled {
				cancel()
			}
			events := make(chan Event, 64)
			go Run(ctx, c.cfg, events)
			done, errs, _ := collect(events)
			if done == nil {
				t.Fatal("no EventDone")
			}
			if (len(errs) > 0) != c.wantErrs {
				t.Fatalf("EventErrors %+v, want any: %v", errs, c.wantErrs)
			}
			for _, e := range errs {
				if e.Fatal != c.wantFatal {
					t.Errorf("EventError %q: Fatal = %v, want %v", e.Message, e.Fatal, c.wantFatal)
				}
			}
			if done.Stopped != c.stopped || done.Stats.Aborted != c.aborted {
				t.Errorf("EventDone: Stopped %v, Aborted %v; want %v, %v", done.Stopped, done.Stats.Aborted, c.stopped, c.aborted)
			}
			if done.Failed != c.failed {
				t.Errorf("EventDone: Failed = %v, want %v", done.Failed, c.failed)
			}
		})
	}
}

// TestReliabilityGuardSeesLateFailure covers #570: after many good lookups,
// an outage that starts late trips the guard within about one window of
// failures, not after a quarter as many failures as there were successes.
func TestReliabilityGuardSeesLateFailure(t *testing.T) {
	const good, entries = 4000, 8000
	var n atomic.Int64
	cfg := Config{
		Domain: "example.com", Entries: makeEntries(entries), Concurrency: 8, Timeout: time.Second,
		Simulate: true, Attempts: 1,
		resolveHook: func(context.Context, string) ([]dns.Record, dns.Outcome) {
			if n.Add(1) <= good {
				return nil, dns.OutcomeNXDomain
			}
			return nil, dns.OutcomeTimeout
		},
	}
	events := make(chan Event, 64)
	go Run(context.Background(), cfg, events)
	var done *Event
	var msg string
	for ev := range events {
		switch ev.Kind {
		case EventError:
			msg = ev.Message
		case EventDone:
			e := ev
			done = &e
		}
	}
	if done == nil || !done.Stats.Aborted {
		t.Fatalf("want the guard to abort; done %v", done)
	}
	if done.Stats.Timeout > 2*autoRateWindow {
		t.Errorf("guard tripped after %d failures, want about %d at most (the last %d lookups)", done.Stats.Timeout, autoRateWindow*reliabilityFailPercent/100, autoRateWindow)
	}
	if !strings.Contains(msg, fmt.Sprintf("of the last %d queries failed", autoRateWindow)) {
		t.Errorf("guard message = %q, want it to name the recent window", msg)
	}
}
