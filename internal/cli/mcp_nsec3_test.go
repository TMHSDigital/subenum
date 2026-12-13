package cli

import (
	"encoding/json"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/internal/labzone"
)

// TestMCPScanNSEC3Collect covers #608: scan's nsec3_collect, the command
// line's -nsec3-collect, is behind the operator's -axfr opt-in like
// nsec_walk. With it, the NSEC3-signed zone's chain is gathered without a
// zone transfer, the report says how it went and how many candidates the
// chain holds, and its queries come out of the call's max_queries. With
// permute, the complete chain narrows the variants to the ones it holds.
func TestMCPScanNSEC3Collect(t *testing.T) {
	t.Parallel()
	z, err := labzone.Parse(strings.NewReader("$DNSSEC nsec3\n@ NS ns1\nns1 A 127.0.0.1\nadmin-legacy A 192.0.2.10\nsecret A 192.0.2.11\n"))
	if err != nil {
		t.Fatal(err)
	}
	srv := dnstest.Start(t, z.Handler([]string{"example.test"}))
	_, port, err := net.SplitHostPort(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	cfg := mcpConfig{allow: []string{"example.test"}, dnsServer: srv.Addr, maxQueries: 100, rate: 1000,
		maxDuration: time.Minute, timeout: 5 * time.Second, maxCalls: 10, transferPort: port}
	const call = `{"domain": "example.test", "words": ["mail", "www", "admin-legacy"], "types": ["A"], "nsec3_collect": true}`
	if r := scanTool(cfg).Call(t.Context(), json.RawMessage(call)); !r.IsError || !strings.Contains(r.Text, "the operator did not start the server with -axfr") {
		t.Errorf("nsec3_collect without -axfr: %+v", r)
	}
	if strings.Contains(string(scanTool(cfg).InputSchema), `"nsec3_collect"`) {
		t.Error("scan's schema offers nsec3_collect without -axfr")
	}

	cfg.axfr = true
	report := callReport(t, func() (string, bool) {
		r := scanTool(cfg).Call(t.Context(), json.RawMessage(call))
		return r.Text, r.IsError
	})
	n := report.NSEC3Collect
	if n == nil || n.Hashes != 4 || !n.Complete || n.Matched != 1 || n.Queries == 0 || n.Stop != "" || n.Error != "" {
		t.Fatalf("nsec3_collect: %+v", n)
	}
	if names := reportNames(report); !slices.Equal(names, []string{"admin-legacy.example.test"}) {
		t.Errorf("results %v, want admin-legacy.example.test", names)
	}
	if report.NSECWalk != nil || report.ZoneTransfer != nil {
		t.Errorf("nsec3_collect alone reported a walk %+v or a transfer %+v", report.NSECWalk, report.ZoneTransfer)
	}
	if n := srv.QueriesFor("example.test", dnsmessage.TypeAXFR); n != 0 {
		t.Errorf("AXFR queries = %d, want 0", n)
	}

	// The collection's queries come out of max_queries, as the walk's do.
	if report.MaxQueries != cfg.maxQueries-int(n.Queries) {
		t.Errorf("max_queries %d after a collection of %d queries, want %d", report.MaxQueries, n.Queries, cfg.maxQueries-int(n.Queries))
	}

	// With permute, the complete chain narrows the variants of the names
	// found to the ones it holds, as on the command line (#477, #608).
	pz, err := labzone.Parse(strings.NewReader("$DNSSEC nsec3\n@ NS ns1\nns1 A 127.0.0.1\nadmin-legacy A 192.0.2.10\nadmin-legacy-dev A 192.0.2.12\n"))
	if err != nil {
		t.Fatal(err)
	}
	psrv := dnstest.Start(t, pz.Handler([]string{"example.test"}))
	cfg.dnsServer = psrv.Addr
	if _, cfg.transferPort, err = net.SplitHostPort(psrv.Addr); err != nil {
		t.Fatal(err)
	}
	const permuteCall = `{"domain": "example.test", "words": ["mail", "www", "admin-legacy"], "types": ["A"], "nsec3_collect": true, "permute": true}`
	report = callReport(t, func() (string, bool) {
		r := scanTool(cfg).Call(t.Context(), json.RawMessage(permuteCall))
		return r.Text, r.IsError
	})
	if p := report.Permutation; p == nil || p.Candidates != 1 || p.Tested != 1 || p.Found != 1 {
		t.Errorf("permute with a complete chain: %+v, want the 1 variant it holds tested and found", p)
	}
	if !slices.ContainsFunc(report.Notices, func(n string) bool {
		return strings.HasPrefix(n, "permute: the NSEC3 chain is complete; testing only the 1 of ")
	}) {
		t.Errorf("notices %q, want the permute pass narrowed by the chain", report.Notices)
	}
	if names := reportNames(report); !slices.Contains(names, "admin-legacy-dev.example.test") {
		t.Errorf("results %v, want the variant admin-legacy-dev.example.test", names)
	}
}

// TestE2EMCPLabNSEC3Collect covers #608: lab_scan takes nsec3_collect, and
// on Lab 8, signed with plain NSEC, the report says why nothing was
// collected.
func TestE2EMCPLabNSEC3Collect(t *testing.T) {
	t.Parallel()
	_, replies := runMCPSession(t, []string{"-max-queries", "1000"},
		mcpCall{"lab_scan", `{"scenario": "lab8-nsec-walk", "words": ["www"], "types": ["A"], "nsec3_collect": true}`})
	r := mcpReportOf(t, replies[0])
	if n := r.NSEC3Collect; n == nil || n.Hashes != 0 || !strings.Contains(n.Stop, "plain NSEC") {
		t.Errorf("lab8 nsec3_collect: %+v", r.NSEC3Collect)
	}
}
