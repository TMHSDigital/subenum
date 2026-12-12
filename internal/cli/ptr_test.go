package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/internal/output"
)

// ptrZone answers a small example.com whose www and api addresses have PTR
// records: one names a host no wordlist holds, one a stale name, one a name
// outside the target and one an excluded name. It counts the queries for
// each name and type.
type ptrZone struct {
	mu   sync.Mutex
	seen map[string]int // "name/TYPE" -> queries
}

func (z *ptrZone) asked(name string, t dnsmessage.Type) int {
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.seen[name+"/"+t.String()]
}

func (z *ptrZone) ptrQueries() int {
	z.mu.Lock()
	defer z.mu.Unlock()
	n := 0
	for k, v := range z.seen {
		if strings.HasSuffix(k, "/"+dnsmessage.TypePTR.String()) {
			n += v
		}
	}
	return n
}

func (z *ptrZone) answer(q dnstest.Query) dnstest.Reply {
	z.mu.Lock()
	z.seen[q.Name+"/"+q.Type.String()]++
	z.mu.Unlock()
	switch q.Name {
	case "example.com":
		return dnstest.Reply{}
	case "www.example.com":
		return dnstest.Reply{A: []string{"192.0.2.10"}}
	case "api.example.com":
		return dnstest.Reply{A: []string{"192.0.2.11"}}
	case "multi.example.com":
		return dnstest.Reply{A: []string{"192.0.2.10", "192.0.2.11"}}
	case "db.example.com":
		return dnstest.Reply{A: []string{"10.0.0.5"}} // private: never reverse-looked up
	case "host-12.dc1.example.com":
		return dnstest.Reply{A: []string{"192.0.2.10"}}
	case "10.2.0.192.in-addr.arpa":
		return dnstest.Reply{PTR: []string{"host-12.dc1.example.com", "stale-1.example.com", "other.example.net", "vpn.corp.example.com", "www.example.com"}}
	case "11.2.0.192.in-addr.arpa":
		return dnstest.Reply{PTR: []string{"api.example.com"}}
	}
	return dnstest.NXDomain
}

// TestE2EPTR covers #436's acceptance: with -ptr, a name reachable only
// through a PTR record is reported with source ptr after forward
// confirmation, a stale PTR name is not reported, and -stats counts the
// pass; private addresses and names or reverse zones -exclude rules out are
// never queried; -max-queries caps the PTR queries; without -ptr no PTR
// query is sent and the output is unchanged.
func TestE2EPTR(t *testing.T) {
	t.Parallel()
	z := &ptrZone{seen: map[string]int{}}
	srv := dnstest.Start(t, z.answer)
	wl := writeFile(t, "wl.txt", "www\napi\ndb\n")
	run := func(extra ...string) (map[string][]string, output.TargetSummary) {
		t.Helper()
		stats := filepath.Join(t.TempDir(), "run.json")
		args := append(localArgs(append([]string{"-dns-server", srv.Addr, "-type", "A", "-progress=false", "-format", "jsonl",
			"-w", wl, "-stats", stats, "-exclude", "*.corp.example.com"}, extra...)...), "example.com")
		code, out := runCLIWith(t, runArgs{args: args})
		if code != exitOK {
			t.Fatalf("exit %d\n%s", code, out)
		}
		sources := map[string][]string{}
		for name, r := range seenResults(t, out) {
			sources[name] = r.Sources
		}
		var s output.Summary
		b, err := os.ReadFile(stats)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &s); err != nil {
			t.Fatal(err)
		}
		return sources, s.Targets[0]
	}

	plain, base := run()
	if len(plain) != 3 || base.PTRAddresses != 0 || base.PTRQueries != 0 {
		t.Errorf("without -ptr: results %v, ptr_addresses %d, ptr_queries %d", plain, base.PTRAddresses, base.PTRQueries)
	}
	if n := z.ptrQueries(); n != 0 {
		t.Fatalf("without -ptr, %d PTR queries were sent", n)
	}

	got, ts := run("-ptr")
	if !slices.Equal(got["host-12.dc1.example.com"], []string{"ptr"}) || len(got) != 4 {
		t.Errorf("-ptr: results %v, want the three wordlist names and host-12.dc1 with source ptr", got)
	}
	if _, ok := got["stale-1.example.com"]; ok {
		t.Error("a stale PTR name that does not resolve was reported")
	}
	if !slices.Equal(got["www.example.com"], []string{"wordlist"}) {
		t.Errorf("www sources %v: a name the main pass found keeps its source", got["www.example.com"])
	}
	// host-12.dc1 and stale-1: www and api were found, other.example.net is
	// outside the target and vpn.corp is excluded.
	if ts.PTRAddresses != 2 || ts.PTRNames != 2 || ts.PTRFound != 1 || ts.PTRQueries < 2 || ts.Verdict != "complete" {
		t.Errorf("-stats: ptr_addresses %d ptr_names %d ptr_found %d ptr_queries %d verdict %s",
			ts.PTRAddresses, ts.PTRNames, ts.PTRFound, ts.PTRQueries, ts.Verdict)
	}
	if ts.QueriesSent < base.QueriesSent+ts.PTRQueries+2 {
		t.Errorf("queries_sent %d does not include the %d PTR queries and the pass's lookups (%d without -ptr)", ts.QueriesSent, ts.PTRQueries, base.QueriesSent)
	}
	if z.asked("5.0.0.10.in-addr.arpa", dnsmessage.TypePTR) != 0 {
		t.Error("a private address was reverse-looked up")
	}
	if z.asked("vpn.corp.example.com", dnsmessage.TypeA) != 0 || z.asked("other.example.net", dnsmessage.TypeA) != 0 {
		t.Error("an excluded or off-target PTR name was looked up")
	}

	// An excluded reverse zone is never asked.
	before := z.ptrQueries()
	got, ts = run("-ptr", "-exclude", "*.corp.example.com,*.2.0.192.in-addr.arpa")
	if z.ptrQueries() != before || ts.PTRAddresses != 0 || len(got) != 3 {
		t.Errorf("excluded reverse zone: %d PTR queries, ptr_addresses %d, results %v", z.ptrQueries()-before, ts.PTRAddresses, got)
	}

	// -max-queries caps the PTR queries as it caps a pass's names.
	before = z.ptrQueries()
	_, ts = run("-ptr", "-max-queries", "1", "-w", writeFile(t, "multi.txt", "multi\n"))
	if n := z.ptrQueries() - before; n != 1 || ts.PTRAddresses != 1 {
		t.Errorf("-max-queries 1: %d PTR queries, ptr_addresses %d; want 1", n, ts.PTRAddresses)
	}
}

// TestPTRResume covers a resumed -ptr run (#436): a restored -ptr hit keeps
// its source, is not a -permute seed, and is not tested again.
func TestPTRResume(t *testing.T) {
	t.Parallel()
	z := &ptrZone{seen: map[string]int{}}
	srv := dnstest.Start(t, z.answer)
	wl := writeFile(t, "wl.txt", "www\n")
	args := append(localArgs("-dns-server", srv.Addr, "-type", "A", "-progress=false", "-format", "jsonl", "-w", wl, "-ptr"), "example.com")
	www := output.Result{Sources: []string{"wordlist"}}
	www.Subdomain, www.Records = "www.example.com", []dns.Record{{Type: "A", Value: "192.0.2.10"}}
	host := output.Result{Sources: []string{"ptr"}}
	host.Subdomain, host.Records = "host-12.dc1.example.com", []dns.Record{{Type: "A", Value: "192.0.2.10"}}
	path := writeState(t, resumeState{Args: args, Targets: []resumeTarget{{Domain: "example.com", MainDone: true, RootDone: 1, Processed: 1, Total: 1,
		Results: []output.Result{www, host}}}})
	code, out := runCLIWith(t, runArgs{args: []string{"-resume", path}})
	got := seenResults(t, out)
	if code != exitOK || !slices.Equal(got["host-12.dc1.example.com"].Sources, []string{"ptr"}) || len(got) != 2 {
		t.Errorf("resumed: exit %d, results %v; want host-12.dc1 restored with source ptr\n%s", code, got, out)
	}
	if n := z.asked("host-12.dc1.example.com", dnsmessage.TypeA); n != 0 {
		t.Errorf("the restored -ptr hit was looked up %d times", n)
	}
	if names := mainPassNames([]output.Result{www, host}); !slices.Equal(names, []string{"www.example.com"}) {
		t.Errorf("mainPassNames = %v, want the -ptr hit left out of the -permute seeds", names)
	}
}

func TestPTRAddresses(t *testing.T) {
	t.Parallel()
	res := func(name string, recs ...dns.Record) output.Result {
		var r output.Result
		r.Subdomain, r.Records = name, recs
		return r
	}
	a := func(v string) dns.Record { return dns.Record{Type: "A", Value: v} }
	got := ptrAddresses([]output.Result{
		res("a.example.com", a("192.0.2.20"), a("10.1.2.3"), dns.Record{Type: "CNAME", Value: "x.example.com"}),
		res("b.example.com", a("192.0.2.3"), dns.Record{Type: "AAAA", Value: "2001:db8::1"}, a("127.0.0.1")),
		res("c.example.com", a("192.0.2.20"), a("198.51.100.9"), a("100.64.0.1")),
	}, []dns.Record{a("198.51.100.9")})
	want := []string{"192.0.2.3", "192.0.2.20", "2001:db8::1"}
	if !slices.Equal(got, want) {
		t.Errorf("ptrAddresses = %v, want %v (unique, public, sorted, no fingerprint)", got, want)
	}
}

// ptrTrioZone answers example.com whose trio name has three public
// addresses, each with a PTR record naming a host under the target. With
// ptrDelay set, PTR answers wait that long; with nxPTR set, every PTR is
// NXDOMAIN. It counts PTR queries.
type ptrTrioZone struct {
	ptrDelay time.Duration
	nxPTR    bool
	ptrs     atomic.Int64
}

func (z *ptrTrioZone) answer(q dnstest.Query) dnstest.Reply {
	if q.Type == dnsmessage.TypePTR {
		z.ptrs.Add(1)
		if z.nxPTR {
			return dnstest.NXDomain
		}
		if rest, ok := strings.CutSuffix(q.Name, ".2.0.192.in-addr.arpa"); ok {
			return dnstest.Reply{PTR: []string{"host-" + rest + ".example.com"}, Delay: z.ptrDelay}
		}
		return dnstest.NXDomain
	}
	switch q.Name {
	case "example.com":
		return dnstest.Reply{}
	case "trio.example.com":
		return dnstest.Reply{A: []string{"192.0.2.10", "192.0.2.11", "192.0.2.12"}}
	case "host-10.example.com", "host-11.example.com", "host-12.example.com":
		return dnstest.Reply{A: []string{"198.51.100.1"}}
	}
	return dnstest.NXDomain
}

// runPTRTrio scans trio.example.com with -ptr on srv and returns the exit
// code, the merged output and the target's report.
func runPTRTrio(t *testing.T, srv *dnstest.Server, extra ...string) (int, string, output.TargetSummary) {
	t.Helper()
	stats := filepath.Join(t.TempDir(), "run.json")
	args := append(localArgs(append([]string{"-dns-server", srv.Addr, "-type", "A", "-progress=false", "-ptr",
		"-w", writeFile(t, "wl.txt", "trio\n"), "-stats", stats}, extra...)...), "example.com")
	code, out := runCLIMergedWith(t, runArgs{args: args})
	var s output.Summary
	if b, err := os.ReadFile(stats); err != nil || json.Unmarshal(b, &s) != nil || len(s.Targets) != 1 {
		t.Fatalf("no report (err %v)\n%s", err, out)
	}
	return code, out, s.Targets[0]
}

// TestE2EPTRMaxQueriesCapsAddresses covers #466: three public addresses
// under -max-queries 2 get exactly two PTR queries, and the one left out is
// named.
func TestE2EPTRMaxQueriesCapsAddresses(t *testing.T) {
	t.Parallel()
	z := &ptrTrioZone{}
	srv := dnstest.Start(t, z.answer)
	code, out, ts := runPTRTrio(t, srv, "-max-queries", "2")
	if code != exitOK || z.ptrs.Load() != 2 || ts.PTRAddresses != 2 {
		t.Errorf("exit %d, %d PTR queries, ptr_addresses %d; want 2 and 2\n%s", code, z.ptrs.Load(), ts.PTRAddresses, out)
	}
	if !strings.Contains(out, "the -max-queries budget of 2 left 1 addresses unasked") {
		t.Errorf("want the capped address named:\n%s", out)
	}

	z2 := &ptrTrioZone{}
	srv2 := dnstest.Start(t, z2.answer)
	if _, _, ts := runPTRTrio(t, srv2); z2.ptrs.Load() != 3 || ts.PTRAddresses != 3 || ts.PTRFound != 3 {
		t.Errorf("uncapped: %d PTR queries, ptr_addresses %d, ptr_found %d; want 3, 3, 3", z2.ptrs.Load(), ts.PTRAddresses, ts.PTRFound)
	}
}

// TestE2EPTRFailedLookups covers #504: a reverse lookup the resolver
// refuses is tried again up to -attempts times; one that still fails is
// counted and named, and lowers the verdict, instead of reading as an
// address with no PTR record.
func TestE2EPTRFailedLookups(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	ptrs := map[string]int{}
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch q.Name {
		case "example.com":
			return dnstest.Reply{}
		case "www.example.com":
			return dnstest.Reply{A: []string{"192.0.2.10"}}
		case "api.example.com":
			return dnstest.Reply{A: []string{"192.0.2.11"}}
		case "host-9.example.com":
			return dnstest.Reply{A: []string{"192.0.2.11"}}
		case "10.2.0.192.in-addr.arpa", "11.2.0.192.in-addr.arpa":
			mu.Lock()
			ptrs[q.Name]++
			n := ptrs[q.Name]
			mu.Unlock()
			// The first address is refused every time, the second once.
			if q.Name == "11.2.0.192.in-addr.arpa" && n > 1 {
				return dnstest.Reply{PTR: []string{"host-9.example.com"}}
			}
			return dnstest.Reply{RCode: dnsmessage.RCodeRefused}
		}
		return dnstest.NXDomain
	})
	stats := filepath.Join(t.TempDir(), "run.json")
	var stdout, stderr lockedBuffer
	code := runWith(runArgs{
		args: []string{"-dns-server", srv.Addr, "-type", "A", "-progress=false", "-format", "jsonl", "-timeout", "5000", "-attempts", "3",
			"-w", writeFile(t, "wl.txt", "www\napi\n"), "-stats", stats, "-ptr", "example.com"},
		stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr,
	})
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, stderr.String())
	}
	if r, ok := seenResults(t, stdout.String())["host-9.example.com"]; !ok || !slices.Equal(r.Sources, []string{"ptr"}) {
		t.Errorf("host-9, behind a lookup that was refused once, was not found: %s", stdout.String())
	}
	mu.Lock()
	if ptrs["10.2.0.192.in-addr.arpa"] != 3 || ptrs["11.2.0.192.in-addr.arpa"] != 2 {
		t.Errorf("PTR queries %v, want 3 for the address refused every time and 2 for the other", ptrs)
	}
	mu.Unlock()
	if want := "1 of 2 reverse lookups failed"; !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr lacks %q:\n%s", want, stderr.String())
	}
	var s output.Summary
	b, err := os.ReadFile(stats)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	ts := s.Targets[0]
	if ts.PTRFailed != 1 || ts.Verdict != "degraded" || !strings.Contains(ts.Reason, "PTR pass: 1 of 2 reverse lookups failed") {
		t.Errorf("-stats: ptr_failed %d, verdict %s (%s); want 1 and degraded by the PTR pass", ts.PTRFailed, ts.Verdict, ts.Reason)
	}
}

// TestE2EPTRThroughPool covers #466: with -r, the PTR queries go to the pool
// members, and one that answers NXDOMAIN for every PTR record is a normal
// answer, not a failure: the pass completes.
func TestE2EPTRThroughPool(t *testing.T) {
	t.Parallel()
	trusted := dnstest.Start(t, (&ptrTrioZone{}).answer)
	a, b := &ptrTrioZone{}, &ptrTrioZone{nxPTR: true}
	srvA, srvB := dnstest.Start(t, a.answer), dnstest.Start(t, b.answer)
	pool := writeFile(t, "resolvers.txt", srvA.Addr+"\n"+srvB.Addr+"\n")
	code, out, ts := runPTRTrio(t, trusted, "-r", pool)
	if code != exitOK || ts.Verdict != "complete" {
		t.Errorf("exit %d, verdict %s (%s); want a complete run\n%s", code, ts.Verdict, ts.Reason, out)
	}
	if a.ptrs.Load()+b.ptrs.Load() < 3 || a.ptrs.Load() == 0 || b.ptrs.Load() == 0 {
		t.Errorf("PTR queries: %d to the first member, %d to the second; want all three addresses asked, spread over both", a.ptrs.Load(), b.ptrs.Load())
	}
	if ts.PTRAddresses != 3 {
		t.Errorf("ptr_addresses %d, want 3", ts.PTRAddresses)
	}
}

// TestE2EPTRMaxDuration covers #466: a -max-duration that runs out while the
// PTR lookups wait on a slow server leaves addresses unasked, says so, and
// makes the verdict degraded with a reason naming the time budget.
func TestE2EPTRMaxDuration(t *testing.T) {
	t.Parallel()
	z := &ptrTrioZone{ptrDelay: 1500 * time.Millisecond}
	srv := dnstest.Start(t, z.answer)
	_, out, ts := runPTRTrio(t, srv, "-t", "1", "-timeout", "3000", "-max-duration", "1s")
	if !strings.Contains(out, "-max-duration ran out after") {
		t.Errorf("want the expired PTR lookups named:\n%s", out)
	}
	if ts.Verdict != "degraded" || !strings.Contains(ts.Reason, "max-duration") {
		t.Errorf("verdict %s (%s), want degraded naming -max-duration", ts.Verdict, ts.Reason)
	}
	if ts.PTRAddresses >= 3 {
		t.Errorf("ptr_addresses %d, want fewer than 3 asked", ts.PTRAddresses)
	}
}

// TestE2EResolverListInline covers #491: -r takes a comma-separated list
// when no file has that name, and a file named like an address is still
// read as a file.
func TestE2EResolverListInline(t *testing.T) {
	zone := (&ptrTrioZone{}).answer
	trusted, a, b := dnstest.Start(t, zone), dnstest.Start(t, zone), dnstest.Start(t, zone)
	run := func(r string) (int, string) {
		t.Helper()
		args := append(localArgs("-dns-server", trusted.Addr, "-type", "A", "-progress=false", "-r", r,
			"-w", writeFile(t, "wl.txt", "trio\n")), "example.com")
		return runCLIMergedWith(t, runArgs{args: args})
	}
	if code, out := run(a.Addr + ", " + b.Addr); code != exitOK || !strings.Contains(out, "Resolver pool: 2 resolvers") {
		t.Errorf("inline list: exit %d, want a two-member pool\n%s", code, out)
	}
	if code, out := run(a.Addr); code != exitOK || !strings.Contains(out, "Resolver pool: 1 resolvers") {
		t.Errorf("a single address: exit %d, want a one-member pool\n%s", code, out)
	}

	// A file whose name is an address is read as the file it is.
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("127.0.0.1", []byte(a.Addr+"\n"+b.Addr+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := run("127.0.0.1"); code != exitOK || !strings.Contains(out, "Resolver pool: 2 resolvers") {
		t.Errorf("file named 127.0.0.1: exit %d, want its two lines read\n%s", code, out)
	}
	if code, out := run("no-such-file.txt"); code != exitFailure || !strings.Contains(out, "reading -r resolver list") {
		t.Errorf("missing file: exit %d, want the read error\n%s", code, out)
	}
}

// TestResumeStateIsChecked: a resume state is input like any other file. A
// pending name outside the target or excluded is not looked up, and a
// restored result that is not a name under the target, or a record value
// subenum would never have written, is dropped with a warning.
func TestResumeStateIsChecked(t *testing.T) {
	t.Parallel()
	z := &ptrZone{seen: map[string]int{}}
	srv := dnstest.Start(t, z.answer)
	wl := writeFile(t, "wl.txt", "www\n")
	args := append(localArgs("-dns-server", srv.Addr, "-type", "A,TXT", "-progress=false", "-format", "jsonl", "-w", wl,
		"-retry-inconclusive", "-exclude", "secret.example.com"), "example.com")
	res := func(name string, recs ...dns.Record) output.Result {
		r := output.Result{Sources: []string{"wordlist"}}
		r.Subdomain, r.Records = name, recs
		return r
	}
	good := res("www.example.com", dns.Record{Type: "A", Value: "192.0.2.10"}, dns.Record{Type: "TXT", Value: "x\x1b[2Jy"})
	good.Takeover = "dangling\x1b[2J" // a marker is checked like a record value (#508)
	st := resumeState{Args: args, Targets: []resumeTarget{{Domain: "example.com", RootDone: 0, Total: 1,
		Results: []output.Result{good, res("evil.other.test"), res("bad\x1b.example.com")},
		Pending: []savedPending{{Name: "victim.other.test", Outcome: "timeout"}, {Name: "secret.example.com", Outcome: "timeout"}},
	}}}
	code, out := runCLIMergedWith(t, runArgs{args: []string{"-resume", writeState(t, st)}})
	if code != exitOK || !strings.Contains(out, "Warning: dropped 6 entries of the resume state") {
		t.Errorf("exit %d, want the dropped entries reported\n%s", code, out)
	}
	if strings.Contains(out, "\x1b") || strings.Contains(out, "[2J") || strings.Contains(out, "evil.other.test") {
		t.Errorf("a dropped entry reached the output:\n%q", out)
	}
	if z.asked("victim.other.test", dnsmessage.TypeA) != 0 || z.asked("secret.example.com", dnsmessage.TypeA) != 0 {
		t.Error("a pending name outside the target or excluded was looked up")
	}
	if got := seenResults(t, lastJSONLines(out)); len(got["www.example.com"].Records) != 1 {
		t.Errorf("www records %v, want the A record alone", got["www.example.com"].Records)
	}
}

// TestE2EPTRSharesMaxQueries covers #478: the PTR pass tests what the
// scan left of -max-queries, as the library's does. With the one wordlist
// name tested, -max-queries 3 leaves two of the three names the PTR records
// give, and -max-queries 1 leaves none, which the report counts as skipped.
func TestE2EPTRSharesMaxQueries(t *testing.T) {
	t.Parallel()
	z := &ptrTrioZone{}
	code, out, ts := runPTRTrio(t, dnstest.Start(t, z.answer), "-max-queries", "3")
	if code != exitOK || ts.PTRAddresses != 3 || ts.PTRNames != 3 || ts.PTRFound != 2 {
		t.Errorf("-max-queries 3: exit %d, ptr_addresses %d, ptr_names %d, ptr_found %d; want 3, 3 and 2\n%s",
			code, ts.PTRAddresses, ts.PTRNames, ts.PTRFound, out)
	}
	if ts.Verdict != "degraded" || !strings.Contains(ts.Reason, "PTR pass: -max-queries reached; 1 candidates not tested") {
		t.Errorf("-max-queries 3: verdict %q (%s), want degraded by the capped PTR pass", ts.Verdict, ts.Reason)
	}

	z = &ptrTrioZone{}
	code, out, ts = runPTRTrio(t, dnstest.Start(t, z.answer), "-max-queries", "1")
	if code != exitOK || ts.PTRAddresses != 1 || ts.PTRNames != 1 || ts.PTRFound != 0 {
		t.Errorf("-max-queries 1: exit %d, ptr_addresses %d, ptr_names %d, ptr_found %d; want 1, 1 and 0\n%s",
			code, ts.PTRAddresses, ts.PTRNames, ts.PTRFound, out)
	}
	if !strings.Contains(out, "the -max-queries budget of 1 was spent by the scan; 1 names the PTR records gave were not tested") {
		t.Errorf("-max-queries 1: want the untested names counted:\n%s", out)
	}
	if ts.Verdict != "degraded" {
		t.Errorf("-max-queries 1: verdict %q (%s), want degraded", ts.Verdict, ts.Reason)
	}
}

// TestE2EDiffBudgetCountsPTRNames: the -diff removed-name check spends what
// the scan and the -ptr pass left of -max-queries. The scan tests 1 name and
// the PTR pass 3, so under -max-queries 5 one of the two missing names can be
// checked and the other is unverified.
func TestE2EDiffBudgetCountsPTRNames(t *testing.T) {
	t.Parallel()
	z := &ptrTrioZone{}
	prev := writeFile(t, "prev.txt", "trio.example.com\ngone-1.example.com\ngone-2.example.com\n")
	_, out, ts := runPTRTrio(t, dnstest.Start(t, z.answer), "-max-queries", "5", "-diff", prev)
	if ts.PTRProcessed != 3 {
		t.Errorf("ptr_processed %d, want 3\n%s", ts.PTRProcessed, out)
	}
	if !strings.Contains(out, "the remaining -max-queries budget covers 1 of them") {
		t.Errorf("want the removed-name check limited to 1 of 2 names:\n%s", out)
	}
}

// TestE2ESimulatePTRSendsNothing covers #509: in simulation mode -ptr sends
// no reverse lookups, and says so. The simulated AAAA values are in a
// documentation range that no address scope leaves out, so the pass's own
// check of the mode is what keeps their PTR queries off the wire.
func TestE2ESimulatePTRSendsNothing(t *testing.T) {
	t.Parallel()
	srv := dnstest.Start(t, func(dnstest.Query) dnstest.Reply { return dnstest.NXDomain })
	code, out := runCLIMerged(t, "-simulate", "-seed", "1", "-hit-rate", "100", "-type", "A,AAAA", "-ptr", "-progress=false",
		"-dns-server", srv.Addr, "-w", writeFile(t, "wl.txt", "www\napi\nmail\n"), "example.com")
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if n := srv.Queries(); n != 0 {
		t.Errorf("a simulated run with -ptr sent %d DNS queries", n)
	}
	if !strings.Contains(out, "-ptr sends no reverse lookups in simulation mode") {
		t.Errorf("the note about -ptr in simulation mode is missing:\n%s", out)
	}
	if strings.Contains(out, "PTR pass for") {
		t.Errorf("a PTR pass ran in simulation mode:\n%s", out)
	}
	if !strings.Contains(out, "www.example.com") {
		t.Errorf("the simulated scan found nothing to look up:\n%s", out)
	}
}

// TestPTRNeedsAddressTypes locks the -ptr refusal (#436), whose rule is
// shared with the other front ends (#581): without A or AAAA in -type there
// are no addresses to look up.
func TestPTRNeedsAddressTypes(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "wl.txt", "www\n")
	code, out := runCLIMerged(t, "-simulate", "-type", "CNAME,TXT", "-ptr", "-w", wl, "example.com")
	if code == exitOK || !strings.Contains(out, "-ptr looks up the addresses found, which need A or AAAA in -type (for example -type A,AAAA)") {
		t.Errorf("-ptr without A or AAAA: exit %d\n%s", code, out)
	}
	if code, out := runCLIMerged(t, "-simulate", "-type", "AAAA", "-ptr", "-progress=false", "-w", wl, "example.com"); code != exitOK {
		t.Errorf("-ptr with AAAA: exit %d\n%s", code, out)
	}
}
