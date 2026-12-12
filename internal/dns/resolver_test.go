package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dnstest"
)

// resolveDomain reports whether one lookup of domain (DefaultTypes, no
// retry) returns records.
func resolveDomain(ctx context.Context, r *net.Resolver, domain string, timeout time.Duration) bool {
	records, _, _ := Lookup{Resolver: r, Timeout: timeout}.ResolveTypes(ctx, domain)
	return len(records) > 0
}

func TestResolveDomain(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{
		"example.com":     {A: "192.0.2.1"},
		"www.example.com": {A: "192.0.2.2"},
	})
	timeout := time.Second
	r := srv.Resolver(timeout)

	tests := []struct {
		name     string
		domain   string
		expected bool
	}{
		{name: "existing apex", domain: "example.com.", expected: true},
		{name: "existing subdomain", domain: "www.example.com.", expected: true},
		{name: "missing domain", domain: "nope.example.com.", expected: false},
		{name: "empty domain", domain: "", expected: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolveDomain(context.Background(), r, tt.domain, timeout)
			if got != tt.expected {
				t.Errorf("ResolveDomain(%q) = %v, want %v", tt.domain, got, tt.expected)
			}
		})
	}
}

func TestResolveDomainTimeout(t *testing.T) {
	addr := startBlackHole(t)
	veryShortTimeout := time.Millisecond
	r := NewResolver(veryShortTimeout, addr)
	if resolveDomain(context.Background(), r, "example.com.", veryShortTimeout) {
		t.Errorf("expected timeout against a black-holed resolver")
	}
}

func TestResolveDomainWithRetry(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{
		"example.com": {A: "192.0.2.1"},
	})
	timeout := time.Second
	r := srv.Resolver(timeout)

	records, result := Lookup{Resolver: r, Timeout: timeout, Attempts: 3, Types: []string{"A"}}.Resolve(context.Background(), "example.com.")
	if result != OutcomeFound {
		t.Errorf("expected example.com to resolve, got %v", result)
	}
	if len(records) == 0 {
		t.Errorf("expected records, got none")
	}

	_, result = Lookup{Resolver: r, Timeout: timeout, Attempts: 2, Types: []string{"A"}}.Resolve(context.Background(), "missing.example.com.")
	if result == OutcomeFound {
		t.Errorf("expected missing name to fail")
	}
}

func TestResolveDomainWithRetryContextCancellation(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{"example.com": {A: "192.0.2.1"}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	timeout := time.Second
	_, result := Lookup{Resolver: srv.Resolver(timeout), Timeout: timeout, Attempts: 5, Types: []string{"A"}}.Resolve(ctx, "example.com.")

	if result == OutcomeFound {
		t.Errorf("expected cancelled context to prevent resolution")
	}
	if srv.Queries() != 0 {
		t.Errorf("expected no query to reach the server on cancelled context, got %d", srv.Queries())
	}
}

func TestCheckWildcard(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{
		"www.example.com": {A: "192.0.2.1"},
	})
	timeout := time.Second
	isWildcard, _, err := Lookup{Resolver: srv.Resolver(timeout), Timeout: timeout, Attempts: 1}.CheckWildcard(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("CheckWildcard returned error: %v", err)
	}
	if isWildcard {
		t.Errorf("expected example.com not to be a wildcard")
	}
}

// TestCheckWildcardInconclusive covers #47: a probe that times out or gets
// SERVFAIL must not be read as "no wildcard", and is retried up to attempts.
func TestCheckWildcardInconclusive(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply testReply
	}{
		{"timeout", testReply{Drop: true}},
		{"servfail", testReply{ServFail: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := startTestDNS(t, map[string]testReply{"*": tc.reply})
			timeout := 100 * time.Millisecond
			// Count queries as the client dials them rather than as the
			// server receives them: on a loaded machine an attempt's 100 ms
			// can run out before its packet is written, so the server may
			// see one query although the probe was retried (#439).
			var dialed atomic.Int64
			ctx := WithQueryCounter(context.Background(), &dialed)
			is, fp, err := Lookup{Resolver: srv.Resolver(timeout), Timeout: timeout, Attempts: 2, Types: []string{"A"}}.CheckWildcard(ctx, "example.com")
			if !errors.Is(err, ErrWildcardInconclusive) {
				t.Fatalf("err = %v, want ErrWildcardInconclusive", err)
			}
			if is || fp != nil {
				t.Fatalf("is=%v fp=%v, want false/nil on an inconclusive check", is, fp)
			}
			// The check stops at the first inconclusive probe, after its two
			// attempts. Go's resolver may itself retry a SERVFAIL, so only
			// require that the retry happened.
			if got := dialed.Load(); got < 2 {
				t.Fatalf("queries dialed = %d, want >= 2 (the probe retried)", got)
			}
		})
	}
}

func TestCheckWildcardCancelled(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, _, err := Lookup{Resolver: srv.Resolver(time.Second), Timeout: time.Second, Attempts: 1}.CheckWildcard(ctx, "example.com")
	if err == nil {
		t.Errorf("expected error from cancelled context")
	}
}

func TestClassify(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want Outcome
	}{
		{name: "nil", err: nil, want: OutcomeFound},
		{
			name: "nxdomain",
			err:  &net.DNSError{Err: "no such host", Name: "missing.example.com", IsNotFound: true},
			want: OutcomeNXDomain,
		},
		{
			name: "timeout",
			err:  &net.DNSError{Err: "i/o timeout", Name: "slow.example.com", IsTimeout: true},
			want: OutcomeTimeout,
		},
		{
			// fixErr's wording for a response carrying RCODE REFUSED.
			name: "refused rcode",
			err:  &net.DNSError{Err: "server refused the query (REFUSED)", Name: "blocked.example.com"},
			want: OutcomeRefused,
		},
		{
			// The DoH 429/503 wording, as Go's resolver copies it (#114).
			name: "doh shedding load",
			err:  &net.DNSError{Err: "DNS-over-HTTPS server refused the query (HTTP 429 Too Many Requests)"},
			want: OutcomeRefused,
		},
		{
			// A closed UDP port (ICMP port unreachable on Linux) is a socket
			// error, not the REFUSED rate-limit signal (#377).
			name: "udp connection refused",
			err:  &net.DNSError{Err: "read udp 127.0.0.1:50000->127.0.0.1:5999: recvfrom: connection refused", Server: "127.0.0.1:5999"},
			want: OutcomeOther,
		},
		{
			// TCP fallback or DoT to a closed port (#377).
			name: "tcp connection refused",
			err:  &net.DNSError{Err: "dial tcp 127.0.0.1:5999: connect: connection refused"},
			want: OutcomeOther,
		},
		{
			name: "windows connection refused",
			err:  &net.DNSError{Err: "dial tcp 127.0.0.1:5999: connectex: No connection could be made because the target machine actively refused it."},
			want: OutcomeOther,
		},
		{
			name: "other dns error",
			err:  &net.DNSError{Err: "server misbehaving", Name: "x.example.com"},
			want: OutcomeOther,
		},
		{
			name: "generic error",
			err:  fmt.Errorf("dial udp: connection refused"),
			want: OutcomeOther,
		},
		{
			name: "wrapped nxdomain",
			err:  fmt.Errorf("lookup: %w", &net.DNSError{Err: "no such host", IsNotFound: true}),
			want: OutcomeNXDomain,
		},
		{
			name: "context canceled",
			err:  fmt.Errorf("lookup x: %w", context.Canceled),
			want: OutcomeCanceled,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Classify(tt.err); got != tt.want {
				t.Errorf("Classify() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestResolveDomainWithRetryCNAMENoData covers #28: a name that exists with
// only an A record has no CNAME. That is a definitive negative, not a resolver
// failure, and it must not be retried.
func TestResolveDomainWithRetryCNAMENoData(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{"www.example.com": {A: "192.0.2.10"}})
	records, outcome := Lookup{Resolver: srv.Resolver(time.Second), Timeout: time.Second, Attempts: 3, Types: []string{"CNAME"}}.Resolve(context.Background(), "www.example.com")
	if len(records) != 0 {
		t.Fatalf("records = %v, want none", records)
	}
	if outcome != OutcomeNXDomain {
		t.Fatalf("outcome = %v, want NXDomain (NODATA)", outcome)
	}
	first := srv.Queries()

	// A second identical call with attempts=1 must issue the same number of
	// queries, proving the attempts=3 call above did not retry.
	_, _ = Lookup{Resolver: srv.Resolver(time.Second), Timeout: time.Second, Attempts: 1, Types: []string{"CNAME"}}.Resolve(context.Background(), "www.example.com")
	if got := srv.Queries() - first; got != first {
		t.Fatalf("attempts=3 issued %d queries, attempts=1 issued %d; NODATA must not be retried", first, got)
	}
}

func TestResolveVerboseNoData(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{
		"www.example.com":   {A: "192.0.2.10"},
		"alias.example.com": {CNAME: "www.example.com"},
	})
	for _, tc := range []struct {
		domain  string
		prefix  string
		outcome Outcome
	}{
		{"www.example.com", "No records: www.example.com (CNAME) in ", OutcomeNXDomain},
		{"alias.example.com", "Resolved: alias.example.com (CNAME: www.example.com) in ", OutcomeFound},
		{"missing.example.com", "Failed to resolve: missing.example.com (Error: ", OutcomeNXDomain},
	} {
		t.Run(tc.domain, func(t *testing.T) {
			var lines []string
			lookup := Lookup{
				Resolver: srv.Resolver(time.Second), Timeout: time.Second,
				Attempts: 1, Types: []string{"CNAME"},
				Logf: func(format string, args ...any) {
					lines = append(lines, fmt.Sprintf(format, args...))
				},
			}
			_, outcome := lookup.Resolve(context.Background(), tc.domain)
			if outcome != tc.outcome {
				t.Errorf("outcome = %v, want %v", outcome, tc.outcome)
			}
			if len(lines) != 1 || !strings.HasPrefix(lines[0], tc.prefix) {
				t.Fatalf("verbose lines = %q, want one beginning %q", lines, tc.prefix)
			}
			if strings.Contains(lines[0], "Error: <nil>") {
				t.Errorf("successful NODATA lookup logged a nil error: %q", lines[0])
			}
		})
	}
}

// TestResolveVerbosePartial covers #605: when one type fails and another
// answers, -v says the answer is partial and why, on every attempt, instead
// of logging it as resolved.
func TestResolveVerbosePartial(t *testing.T) {
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		if q.Type == dnsmessage.TypeAAAA {
			return dnstest.Refused
		}
		return dnstest.Reply{A: []string{"192.0.2.10"}}
	})
	var lines []string
	lookup := Lookup{
		Resolver: NewResolver(time.Second, srv.Addr), Timeout: time.Second, Attempts: 2,
		Logf: func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) },
	}
	_, outcome, partial := lookup.ResolvePartial(context.Background(), "www.example.com")
	if outcome != OutcomeFound || !partial {
		t.Fatalf("outcome %v partial %v, want a partial answer", outcome, partial)
	}
	if len(lines) != 2 {
		t.Fatalf("verbose lines = %q, want one per attempt", lines)
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "Partial: www.example.com (A: 192.0.2.10; a type failed: ") || !strings.Contains(line, "REFUSED") {
			t.Errorf("verbose line %q, want it to say the answer is partial and name the refusal", line)
		}
	}
}

// TestCheckWildcardCNAMEFingerprint covers the second half of #28: with
// -type CNAME the wildcard fingerprint must carry the CNAME target, otherwise
// recordsSubset can never filter CNAME-wildcard answers under -force.
func TestCheckWildcardCNAMEFingerprint(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{
		"*":                {CNAME: "edge.example.net"},
		"edge.example.net": {A: "192.0.2.50"},
	})
	is, fp, err := Lookup{Resolver: srv.Resolver(time.Second), Timeout: time.Second, Attempts: 1, Types: []string{"CNAME"}}.CheckWildcard(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("CheckWildcard: %v", err)
	}
	if !is {
		t.Fatal("expected CNAME wildcard to be detected")
	}
	want := Record{Type: "CNAME", Value: "edge.example.net"}
	if len(fp) != 1 || fp[0] != want {
		t.Fatalf("fingerprint = %v, want [%v]", fp, want)
	}

	// A real hit under the same wildcard returns the same CNAME, so it is a
	// subset of the fingerprint and would be filtered.
	recs, _, _ := Lookup{Resolver: srv.Resolver(time.Second), Timeout: time.Second, Types: []string{"CNAME"}}.ResolveTypes(context.Background(), "www.example.com")
	if len(recs) != 1 || recs[0] != want {
		t.Fatalf("www CNAME records = %v, want [%v]", recs, want)
	}
}

func TestResolveDomainWithRetryCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, outcome := Lookup{Resolver: NewResolver(time.Second, startBlackHole(t)), Timeout: time.Second, Attempts: 3}.Resolve(ctx, "x.example.com")
	if outcome != OutcomeCanceled {
		t.Fatalf("outcome = %v, want Canceled", outcome)
	}
}

func TestResolveDomainWithRetryNXDomainNoRetry(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{})
	_, outcome := Lookup{Resolver: srv.Resolver(time.Second), Timeout: time.Second, Attempts: 3, Types: []string{"A"}}.Resolve(context.Background(), "nope.example.com.")
	if outcome != OutcomeNXDomain {
		t.Fatalf("outcome = %v, want NXDomain", outcome)
	}
	if got := srv.Queries(); got != 1 {
		t.Fatalf("queries = %d, want 1 (NXDOMAIN must not be retried)", got)
	}
}

func TestCheckWildcardFingerprint(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{
		"*": {A: "192.0.2.99"},
	})
	is, fp, err := Lookup{Resolver: srv.Resolver(time.Second), Timeout: time.Second, Attempts: 1}.CheckWildcard(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("CheckWildcard: %v", err)
	}
	if !is {
		t.Fatal("expected wildcard")
	}
	foundIP := false
	for _, r := range fp {
		if r.Type == "A" && r.Value == "192.0.2.99" {
			foundIP = true
		}
	}
	if !foundIP {
		t.Fatalf("fingerprint %v missing A 192.0.2.99", fp)
	}
}

func TestResolveTypesTCPFallbackOnTruncation(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{
		"big.example.com": {A: "192.0.2.1", Truncated: true},
	})
	recs, _, err := Lookup{Resolver: srv.Resolver(2 * time.Second), Timeout: 2 * time.Second, Types: []string{"A"}}.ResolveTypes(context.Background(), "big.example.com.")
	if err != nil {
		t.Fatalf("ResolveTypes: %v", err)
	}
	if len(recs) != 1 || recs[0].Type != "A" || recs[0].Value != "192.0.2.1" {
		t.Fatalf("records = %v, want A 192.0.2.1", recs)
	}
	if srv.Queries() < 2 {
		t.Fatalf("queries = %d, want UDP then TCP", srv.Queries())
	}
}

func TestLiveResolverSmoke(t *testing.T) {
	if os.Getenv("SUBENUM_NETWORK_TESTS") != "1" {
		t.Skip("set SUBENUM_NETWORK_TESTS=1 to enable live resolver smoke test")
	}
	timeout := 3 * time.Second
	r := NewResolver(timeout, "8.8.8.8:53")
	if !resolveDomain(context.Background(), r, "example.com.", timeout) {
		t.Fatal("expected example.com to resolve via 8.8.8.8")
	}
}

func TestResolveTypesAAAA(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{"v6.example.com": {A: "192.0.2.1", AAAA: "2001:db8::1"}})
	recs, _, err := Lookup{Resolver: srv.Resolver(time.Second), Timeout: time.Second, Types: DefaultTypes}.ResolveTypes(context.Background(), "v6.example.com")
	if err != nil {
		t.Fatalf("ResolveTypes: %v", err)
	}
	want := []Record{{Type: "A", Value: "192.0.2.1"}, {Type: "AAAA", Value: "2001:db8::1"}}
	if len(recs) != 2 || recs[0] != want[0] || recs[1] != want[1] {
		t.Fatalf("records = %v, want %v", recs, want)
	}
}

// TestResolveTypesServFailOutranksNXDomain covers #31: SERVFAIL on A followed
// by NXDOMAIN on AAAA must classify as a failure (and be retried), not as a
// definitive NXDOMAIN.
func TestResolveTypesServFailOutranksNXDomain(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{"flaky.example.com": {ServFailA: true}})
	r := srv.Resolver(time.Second)

	_, outcome := Lookup{Resolver: r, Timeout: time.Second, Attempts: 1, Types: DefaultTypes}.Resolve(context.Background(), "flaky.example.com")
	if outcome == OutcomeNXDomain {
		t.Fatal("SERVFAIL on A was masked by NXDOMAIN on AAAA")
	}
	if outcome != OutcomeOther {
		t.Fatalf("outcome = %v, want Other (SERVFAIL)", outcome)
	}
	single := srv.Queries()

	_, _ = Lookup{Resolver: r, Timeout: time.Second, Attempts: 3, Types: DefaultTypes}.Resolve(context.Background(), "flaky.example.com")
	if retried := srv.Queries() - single; retried <= single {
		t.Fatalf("attempts=3 sent %d queries vs %d for attempts=1; the failure was not retried", retried, single)
	}
}

// TestResolvePartialRetriesAndFlags covers #357: an A answer with an AAAA
// timeout is not a plain found. The whole lookup is tried again, and when the
// AAAA lookup fails on every attempt the A records come back flagged partial.
func TestResolvePartialRetriesAndFlags(t *testing.T) {
	var aQueries atomic.Int64
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch q.Type {
		case dnsmessage.TypeA:
			aQueries.Add(1)
			return dnstest.Reply{A: []string{"192.0.2.1"}}
		case dnsmessage.TypeAAAA:
			return dnstest.Dropped
		}
		return dnstest.Reply{}
	})
	timeout := 200 * time.Millisecond
	l := Lookup{Resolver: NewResolver(timeout, srv.Addr), Timeout: timeout, Attempts: 3, Types: []string{"A", "AAAA"}}
	recs, outcome, partial := l.ResolvePartial(context.Background(), "half.example.com")
	if outcome != OutcomeFound || !partial {
		t.Fatalf("outcome = %v, partial = %v; want Found, partial", outcome, partial)
	}
	if len(recs) != 1 || recs[0] != (Record{Type: "A", Value: "192.0.2.1"}) {
		t.Fatalf("records = %v, want only the A record", recs)
	}
	if got := aQueries.Load(); got != 3 {
		t.Fatalf("A queries = %d, want 3 (the partial answer must be retried)", got)
	}
}

// TestResolvePartialCompleteAnswer: an AAAA NODATA is a complete answer, not
// a partial one, and is not retried.
func TestResolvePartialCompleteAnswer(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{"v4.example.com": {A: "192.0.2.1"}})
	recs, outcome, partial := Lookup{Resolver: srv.Resolver(time.Second), Timeout: time.Second, Attempts: 3, Types: DefaultTypes}.ResolvePartial(context.Background(), "v4.example.com")
	if outcome != OutcomeFound || partial || len(recs) != 1 {
		t.Fatalf("records = %v, outcome = %v, partial = %v; want one A record, Found, not partial", recs, outcome, partial)
	}
	if got := srv.Queries(); got != 2 {
		t.Fatalf("queries = %d, want 2 (one A, one AAAA)", got)
	}
}

// TestResolveTypesSlowADoesNotStarveAAAA covers ROADMAP N3: each record type has
// its own timeout, so an A answer slower than -timeout cannot use up the AAAA
// lookup's budget.
func TestResolveTypesSlowADoesNotStarveAAAA(t *testing.T) {
	srv := startTestDNS(t, map[string]testReply{"slow.example.com": {A: "192.0.2.1", AAAA: "2001:db8::2", DelayA: 600 * time.Millisecond}})
	timeout := 300 * time.Millisecond
	recs, _, err := Lookup{Resolver: srv.Resolver(timeout), Timeout: timeout, Types: DefaultTypes}.ResolveTypes(context.Background(), "slow.example.com")
	if len(recs) != 1 || recs[0] != (Record{Type: "AAAA", Value: "2001:db8::2"}) {
		t.Fatalf("records = %v (err %v), want only the AAAA record", recs, err)
	}
	if Classify(err) != OutcomeTimeout {
		t.Fatalf("err = %v, want the A timeout reported", err)
	}
}

// TestFingerprintProbesConcurrent covers #464: the five initial wildcard
// probes go out together. The server answers none of them until all five
// have arrived, so probes sent one after another never get an answer in
// time; nothing is measured against the clock (#511).
func TestFingerprintProbesConcurrent(t *testing.T) {
	var arrived atomic.Int64
	var alone atomic.Bool
	all := make(chan struct{})
	srv := dnstest.Start(t, func(dnstest.Query) dnstest.Reply {
		if arrived.Add(1) == fingerprintProbes {
			close(all)
		}
		select {
		case <-all:
		case <-time.After(5 * time.Second):
			alone.Store(true) // the others were not sent while this one waited
		}
		return dnstest.Reply{RCode: dnsmessage.RCodeNameError}
	})
	l := Lookup{Resolver: NewResolver(30*time.Second, srv.Addr), Timeout: 30 * time.Second, Attempts: 1, Types: []string{"A"}}
	is, fp, err := l.FingerprintWildcard(context.Background(), "example.com")
	if err != nil || is || len(fp) != 0 {
		t.Fatalf("FingerprintWildcard = %v, %v, %v; want no wildcard", is, fp, err)
	}
	if alone.Load() {
		t.Error("a probe waited for the others in vain: they were sent one after another")
	}
	if n := srv.Queries(); n != fingerprintProbes {
		t.Errorf("%d probe queries, want %d", n, fingerprintProbes)
	}
}
