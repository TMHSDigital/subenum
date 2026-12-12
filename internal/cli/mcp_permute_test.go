package cli

import (
	"encoding/json"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/dnstest"
	"golang.org/x/net/dns/dnsmessage"
)

// mcpTestZone answers A for names, NS and the transfer for the apex, and
// NXDOMAIN for the rest, as a scan's preflight and wildcard probes expect.
func mcpTestZone(t *testing.T, apex string, names, transfer []string) *dnstest.Server {
	t.Helper()
	return dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch {
		case q.Type == dnsmessage.TypeAXFR && transfer != nil:
			return dnstest.Reply{Transfer: transfer}
		case q.Name == apex && q.Type == dnsmessage.TypeNS:
			return dnstest.Reply{NS: []string{"ns1." + apex}}
		case q.Name == "ns1."+apex && q.Type == dnsmessage.TypeA:
			return dnstest.Reply{A: []string{"127.0.0.1"}}
		case q.Name == apex || q.Name == "ns1."+apex:
			return dnstest.Reply{}
		case slices.Contains(names, q.Name):
			if q.Type == dnsmessage.TypeA {
				return dnstest.Reply{A: []string{"192.0.2.10"}}
			}
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	})
}

// callReport makes one tool call and decodes its report.
func callReport(t *testing.T, call func() (string, bool)) mcpReport {
	t.Helper()
	text, _ := call()
	var r mcpReport
	if err := json.Unmarshal([]byte(text), &r); err != nil {
		t.Fatalf("not a scan report: %s", text)
	}
	return r
}

// TestMCPScanPermute covers #405: permute runs a second pass over variants
// of the names found, within what is left of max_queries, and its finds join
// the results.
func TestMCPScanPermute(t *testing.T) {
	t.Parallel()
	srv := mcpTestZone(t, "example.test", []string{"api.example.test", "api-dev.example.test"}, nil)
	tool := scanTool(mcpConfig{allow: []string{"example.test"}, dnsServer: srv.Addr, maxQueries: 1000, rate: 1000,
		maxDuration: time.Minute, timeout: 5 * time.Second, maxCalls: 10})
	call := func(args string) func() (string, bool) {
		return func() (string, bool) {
			r := tool.Call(t.Context(), json.RawMessage(args))
			return r.Text, r.IsError
		}
	}

	r := callReport(t, call(`{"domain": "example.test", "words": ["api", "www"], "types": ["A"], "permute": true}`))
	p := r.Permutation
	if p == nil {
		t.Fatalf("no permutation in the report: %+v", r)
	}
	var names []string
	for _, res := range r.Results {
		names = append(names, res.Name)
	}
	if !slices.Contains(names, "api-dev.example.test") || r.Found != 2 {
		t.Errorf("results %v, want api and the variant api-dev", names)
	}
	if p.Found != 1 || p.Tested == 0 || p.Tested != int64(p.Candidates) || p.Verdict != "complete" {
		t.Errorf("permutation %+v, want every variant tested, one found, complete", p)
	}

	// Without permute there is no pass and no variant.
	r = callReport(t, call(`{"domain": "example.test", "words": ["api", "www"], "types": ["A"]}`))
	if r.Permutation != nil || r.Found != 1 {
		t.Errorf("without permute: found %d, permutation %+v", r.Found, r.Permutation)
	}

	// A budget the scan spends leaves the pass nothing.
	r = callReport(t, call(`{"domain": "example.test", "words": ["api", "www"], "types": ["A"], "permute": true, "max_queries": 2}`))
	if p := r.Permutation; p == nil || p.Tested != 0 || p.Skipped == 0 || p.Verdict != "degraded" {
		t.Errorf("max_queries spent by the scan: %+v, want every variant skipped and degraded", p)
	}

	// Part of the budget left: as on the command line, the pass builds the
	// variants, tests what the scan left and counts the rest as skipped by
	// the cap (#506).
	r = callReport(t, call(`{"domain": "example.test", "words": ["api", "www"], "types": ["A"], "permute": true, "max_queries": 5}`))
	if p := r.Permutation; p == nil || p.Tested != 3 || p.Skipped != int64(p.Candidates)-3 || p.Verdict != "degraded" || !strings.Contains(p.Reason, "max_queries reached") {
		t.Errorf("max_queries 5: %+v, want 3 variants tested, the rest skipped by the cap", p)
	}
}

// TestE2EMCPLabScanPermute covers #405: lab_scan accepts permute, so agents
// can practise it; lab1 has no variants of its names, so the pass finds
// nothing but tests them.
func TestE2EMCPLabScanPermute(t *testing.T) {
	t.Parallel()
	_, replies := runMCPSession(t, []string{"-max-queries", "1000"},
		mcpCall{"lab_scan", `{"words": ["www", "mail"], "permute": true}`},
	)
	r := mcpReportOf(t, replies[0])
	if p := r.Permutation; p == nil || p.Candidates == 0 || p.Tested != int64(p.Candidates) || p.Found != 0 || p.Verdict != "complete" {
		t.Errorf("lab_scan permute: %+v", r.Permutation)
	}
}

// TestMCPScanZoneTransfer covers #405: zone_transfer is refused unless the
// server was started with -axfr, and with it the report says which name
// servers allowed a transfer and the names it gave are verified like words.
func TestMCPScanZoneTransfer(t *testing.T) {
	t.Parallel()
	srv := mcpTestZone(t, "example.test", []string{"zt.example.test", "gone.example.test"}, []string{"zt.example.test", "stale.example.test"})
	_, port, err := net.SplitHostPort(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	cfg := mcpConfig{allow: []string{"example.test"}, dnsServer: srv.Addr, maxQueries: 100, rate: 1000,
		maxDuration: time.Minute, timeout: 5 * time.Second, maxCalls: 10, transferPort: port}

	off := scanTool(cfg)
	r := off.Call(t.Context(), json.RawMessage(`{"domain": "example.test", "words": ["www"], "zone_transfer": true}`))
	if !r.IsError || !strings.Contains(r.Text, "the operator did not start the server with -axfr") {
		t.Errorf("zone_transfer without -axfr: %+v", r)
	}
	if n := srv.QueriesFor("example.test", dnsmessage.TypeAXFR); n != 0 {
		t.Errorf("a refused call asked for %d transfers", n)
	}

	cfg.axfr = true
	on := scanTool(cfg)
	report := callReport(t, func() (string, bool) {
		r := on.Call(t.Context(), json.RawMessage(`{"domain": "example.test", "words": ["www"], "types": ["A"], "zone_transfer": true}`))
		return r.Text, r.IsError
	})
	z := report.ZoneTransfer
	if z == nil || z.Names != 2 || !slices.Equal(z.Allowed, []string{"ns1.example.test"}) || z.Error != "" {
		t.Fatalf("zone_transfer: %+v", z)
	}
	if report.Found != 1 || report.Results[0].Name != "zt.example.test" {
		t.Errorf("results %+v, want the transferred name that resolves", report.Results)
	}

	// Empty words test only the transferred names (#527); without a zone
	// ask they are a call that cannot start.
	report = callReport(t, func() (string, bool) {
		r := on.Call(t.Context(), json.RawMessage(`{"domain": "example.test", "words": [], "types": ["A"], "zone_transfer": true}`))
		return r.Text, r.IsError
	})
	if report.Found != 1 || report.Results[0].Name != "zt.example.test" {
		t.Errorf("empty words with zone_transfer: %+v", report)
	}
	if r := on.Call(t.Context(), json.RawMessage(`{"domain": "example.test", "words": []}`)); !strings.Contains(r.Text, "no usable entries") {
		t.Errorf("empty words alone: %+v", r)
	}

	// An excluded name server is never asked.
	before := srv.QueriesFor("example.test", dnsmessage.TypeAXFR)
	report = callReport(t, func() (string, bool) {
		r := on.Call(t.Context(), json.RawMessage(`{"domain": "example.test", "words": ["www"], "types": ["A"], "zone_transfer": true, "exclude": ["ns1.example.test"]}`))
		return r.Text, r.IsError
	})
	if n := srv.QueriesFor("example.test", dnsmessage.TypeAXFR); n != before {
		t.Errorf("an excluded name server was asked for a transfer")
	}
	if report.ZoneTransfer == nil || len(report.ZoneTransfer.Allowed) != 0 {
		t.Errorf("excluded name server: %+v", report.ZoneTransfer)
	}
}

// TestMCPAXFRFlag covers #405: -axfr adds zone_transfer to scan's schema.
func TestMCPAXFRFlag(t *testing.T) {
	cfg, code, ok := parseMCPFlags([]string{"-allow", "example.com", "-axfr"}, &strings.Builder{})
	if !ok || code != exitOK || !cfg.axfr {
		t.Fatalf("-axfr: ok %v code %d axfr %v", ok, code, cfg.axfr)
	}
	if !strings.Contains(string(scanTool(cfg).InputSchema), `"zone_transfer"`) {
		t.Error("scan's schema has no zone_transfer with -axfr")
	}
}

// TestE2EMCPLabZoneArguments covers #475: lab_scan practises Labs 7 and 8.
// zone_transfer finds the names no wordlist holds in lab7, nsec_walk lists
// them in lab8, and each is reported like scan's zone_transfer.
func TestE2EMCPLabZoneArguments(t *testing.T) {
	t.Parallel()
	_, replies := runMCPSession(t, []string{"-max-queries", "1000"},
		mcpCall{"lab_scan", `{"scenario": "lab7-zone-transfer", "words": ["www"], "types": ["A"], "zone_transfer": true}`},
		mcpCall{"lab_scan", `{"scenario": "lab8-nsec-walk", "words": ["www"], "types": ["A"], "nsec_walk": true}`},
		mcpCall{"lab_scan", `{"scenario": "lab8-nsec-walk", "words": ["www"], "types": ["A"]}`},
	)
	transfer := mcpReportOf(t, replies[0])
	if z := transfer.ZoneTransfer; z == nil || z.Names == 0 || len(z.Allowed) == 0 || z.Error != "" {
		t.Errorf("lab7 zone_transfer: %+v", transfer.ZoneTransfer)
	}
	if names := reportNames(transfer); !slices.Contains(names, "billing-legacy") || !slices.Contains(names, "k8s-ingress-eu2") {
		t.Errorf("lab7 results %v lack the transferred names", names)
	}

	walk := mcpReportOf(t, replies[1])
	if w := walk.NSECWalk; w == nil || w.Names < 5 || w.Stop != "" || w.Error != "" || w.Queries == 0 {
		t.Errorf("lab8 nsec_walk: %+v", walk.NSECWalk)
	}
	if names := reportNames(walk); !slices.Contains(names, "payroll-archive") || !slices.Contains(names, "qa.build-farm") {
		t.Errorf("lab8 results %v lack the walked names", names)
	}
	if walk.ZoneTransfer != nil {
		t.Errorf("nsec_walk alone reported a zone transfer: %+v", walk.ZoneTransfer)
	}

	plain := mcpReportOf(t, replies[2])
	if plain.NSECWalk != nil || slices.Contains(reportNames(plain), "payroll-archive") {
		t.Errorf("without nsec_walk: walk %+v, names %v", plain.NSECWalk, reportNames(plain))
	}
}

// TestMCPScanNSECWalkNeedsAXFR covers #475: scan's nsec_walk is behind the
// operator's -axfr opt-in, like zone_transfer.
func TestMCPScanNSECWalkNeedsAXFR(t *testing.T) {
	t.Parallel()
	srv := mcpTestZone(t, "example.test", nil, nil)
	cfg := mcpConfig{allow: []string{"example.test"}, dnsServer: srv.Addr, maxQueries: 100, rate: 1000,
		maxDuration: time.Minute, timeout: 5 * time.Second, maxCalls: 10}
	r := scanTool(cfg).Call(t.Context(), json.RawMessage(`{"domain": "example.test", "words": ["www"], "nsec_walk": true}`))
	if !r.IsError || !strings.Contains(r.Text, "the operator did not start the server with -axfr") {
		t.Errorf("nsec_walk without -axfr: %+v", r)
	}
	cfg.axfr = true
	report := callReport(t, func() (string, bool) {
		r := scanTool(cfg).Call(t.Context(), json.RawMessage(`{"domain": "example.test", "words": ["www"], "types": ["A"], "nsec_walk": true}`))
		return r.Text, r.IsError
	})
	// The test zone is unsigned: the walk does not run, and says why.
	if w := report.NSECWalk; w == nil || w.Names != 0 || w.Stop == "" {
		t.Errorf("unsigned zone nsec_walk: %+v", report.NSECWalk)
	}
}

// TestE2EMCPSRVAndFollowRecords covers #476: lab_scan and scan take srv and
// follow_records, as the command line's -srv and -follow-records. In lab11,
// srv finds the three services a host-name list misses, and srv without SRV
// in types is refused; in lab1, follow_records finds an alias's target.
func TestE2EMCPSRVAndFollowRecords(t *testing.T) {
	t.Parallel()
	_, replies := runMCPSession(t, []string{"-max-queries", "1000"},
		mcpCall{"lab_scan", `{"scenario": "lab11-srv", "words": ["www"], "types": ["A", "SRV"], "srv": true}`},
		mcpCall{"lab_scan", `{"scenario": "lab11-srv", "words": ["www"], "types": ["A"], "srv": true}`},
		mcpCall{"lab_scan", `{"scenario": "lab1-first-scan", "words": ["shop"], "types": ["A", "CNAME"], "follow_records": true}`},
		mcpCall{"lab_scan", `{"scenario": "lab11-srv", "words": ["www"], "types": ["a", "srv"], "srv": true}`},
	)
	names := reportNames(mcpReportOf(t, replies[0]))
	for _, want := range []string{"_sip._tcp", "_ldap._tcp", "_autodiscover._tcp"} {
		if !slices.Contains(names, want) {
			t.Errorf("srv: results %v lack %s", names, want)
		}
	}
	if text, isErr := toolText(t, replies[1]); !isErr || !strings.Contains(text, "srv needs SRV in types") {
		t.Errorf("srv without SRV in types: isError %v, %s", isErr, text)
	}
	// In lab1, shop is an alias for www, which no word names.
	if names := reportNames(mcpReportOf(t, replies[2])); !slices.Contains(names, "www") {
		t.Errorf("follow_records: results %v lack the CNAME target www", names)
	}
	// Types are matched without case, as the library parses them (#581).
	if names := reportNames(mcpReportOf(t, replies[3])); !slices.Contains(names, "_sip._tcp") {
		t.Errorf("srv with lower-case types: results %v lack _sip._tcp", names)
	}
}

// TestE2EMCPLabDelegationStaysLocal covers #515: with NS in types, the
// delegation check of a name that ends SERVFAIL is asked of the zone's name
// servers, and in lab_scan those are the lab server, as on the command
// line. Sent to the address the scenario gives its name server, the check
// would leave the machine and time out, and legacy would have no hint.
func TestE2EMCPLabDelegationStaysLocal(t *testing.T) {
	t.Parallel()
	_, replies := runMCPSession(t, nil,
		mcpCall{"lab_scan", `{"scenario": "lab9-dangling-delegation", "words": ["www", "legacy"], "types": ["A", "NS"]}`})
	r := mcpReportOf(t, replies[0])
	hints := map[string]string{}
	for _, res := range r.Results {
		hints[res.Name] = res.Takeover
	}
	if hint, ok := hints["legacy.lab.example"]; !ok || hint != "dangling-ns" {
		t.Errorf("legacy.lab.example: found %v, takeover %q; want it found with dangling-ns (results %v, outcomes %+v)", ok, hint, r.Results, r.Outcomes)
	}
}

// TestE2EMCPPTR covers #476: scan takes ptr, the command line's -ptr, run
// by the library's pass. A name only a PTR record gives joins the results,
// a stale PTR name does not, the report's ptr counts the pass, and a
// permute pass after it does not run the PTR pass again.
func TestE2EMCPPTR(t *testing.T) {
	t.Parallel()
	var ptrQueries atomic.Int32
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		if q.Type == dnsmessage.TypePTR {
			ptrQueries.Add(1)
		}
		switch q.Name {
		case "lab.example":
			return dnstest.Reply{}
		case "www.lab.example", "host-12.dc1.lab.example":
			return dnstest.Reply{A: []string{"192.0.2.10"}}
		case "10.2.0.192.in-addr.arpa":
			return dnstest.Reply{PTR: []string{"host-12.dc1.lab.example", "stale-1.lab.example", "other.example.net"}}
		}
		return dnstest.NXDomain
	})
	_, replies := runMCPSession(t, []string{"-allow", "lab.example", "-dns-server", srv.Addr, "-rate", "1000", "-timeout", "5000", "-max-queries", "1000"},
		mcpCall{"scan", `{"domain": "lab.example", "words": ["www"], "types": ["A"], "ptr": true, "permute": true}`},
		mcpCall{"scan", `{"domain": "lab.example", "words": ["www"], "types": ["A"]}`},
	)
	r := mcpReportOf(t, replies[0])
	if want := []string{"host-12.dc1", "www"}; !slices.Equal(reportNames(r), want) {
		t.Errorf("ptr: names %v, want %v", reportNames(r), want)
	}
	if r.PTR == nil || *r.PTR != (mcpPTR{Addresses: 1, Candidates: 2}) {
		t.Errorf("ptr: report %+v, want 1 address and 2 candidates", r.PTR)
	}
	if r.Permutation == nil {
		t.Error("ptr with permute: no permutation report")
	}
	if n := ptrQueries.Load(); n != 1 {
		t.Errorf("%d PTR queries, want 1: the permutation pass must not look the address up again", n)
	}
	if r := mcpReportOf(t, replies[1]); r.PTR != nil || len(r.Results) != 1 {
		t.Errorf("without ptr: ptr %+v, results %v", r.PTR, reportNames(r))
	}
}

// TestMCPPassOrder covers #506: the MCP server runs the command line's
// passes in its order. The PTR pass follows the permute pass, so the
// address of a variant it found is looked up too. The permute pass follows
// no records, even with follow_records on.
func TestMCPPassOrder(t *testing.T) {
	t.Parallel()
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch {
		case q.Type == dnsmessage.TypePTR && q.Name == "77.2.0.192.in-addr.arpa":
			return dnstest.Reply{PTR: []string{"hidden.example.test"}}
		case q.Type == dnsmessage.TypePTR:
			return dnstest.NXDomain
		case q.Name == "example.test":
			return dnstest.Reply{}
		case q.Name == "api.example.test" && q.Type == dnsmessage.TypeA:
			return dnstest.Reply{A: []string{"192.0.2.10"}}
		case q.Name == "api-dev.example.test" && q.Type == dnsmessage.TypeCNAME:
			return dnstest.Reply{CNAME: "linked.example.test."}
		case q.Name == "api-dev.example.test" && q.Type == dnsmessage.TypeA:
			return dnstest.Reply{A: []string{"192.0.2.77"}}
		case q.Name == "hidden.example.test" || q.Name == "linked.example.test":
			if q.Type == dnsmessage.TypeA {
				return dnstest.Reply{A: []string{"192.0.2.99"}}
			}
			return dnstest.Reply{}
		case q.Name == "api.example.test" || q.Name == "api-dev.example.test":
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	})
	tool := scanTool(mcpConfig{allow: []string{"example.test"}, dnsServer: srv.Addr, maxQueries: 1000, rate: 1000,
		maxDuration: time.Minute, timeout: 5 * time.Second, maxCalls: 10})
	r := callReport(t, func() (string, bool) {
		res := tool.Call(t.Context(), json.RawMessage(`{"domain": "example.test", "words": ["api"], "types": ["A", "CNAME"], "permute": true, "ptr": true, "follow_records": true}`))
		return res.Text, res.IsError
	})
	var names []string
	for _, res := range r.Results {
		names = append(names, res.Name)
	}
	if !slices.Contains(names, "api-dev.example.test") || !slices.Contains(names, "hidden.example.test") {
		t.Errorf("results %v: want the variant api-dev and hidden, which the PTR record of api-dev's address names", names)
	}
	if slices.Contains(names, "linked.example.test") {
		t.Errorf("results %v: the permute pass followed api-dev's CNAME", names)
	}
	if r.Permutation == nil || r.Permutation.Found != 1 || r.PTR == nil || r.PTR.Candidates != 1 {
		t.Errorf("permutation %+v, ptr %+v", r.Permutation, r.PTR)
	}
}

// TestMCPScanNSChecksNeedAXFR checks that a scan call with NS in types
// asks the domain's own name servers about a failing name only when the
// operator started the server with -axfr, as zone transfers do.
func TestMCPScanNSChecksNeedAXFR(t *testing.T) {
	t.Parallel()
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch {
		case q.Name == "example.test" && q.Type == dnsmessage.TypeNS:
			return dnstest.Reply{NS: []string{"ns1.example.test"}}
		case q.Name == "ns1.example.test" && q.Type == dnsmessage.TypeA:
			return dnstest.Reply{A: []string{"127.0.0.1"}}
		case q.Name == "example.test" || q.Name == "ns1.example.test":
			return dnstest.Reply{}
		case q.Name == "broken.example.test":
			return dnstest.Reply{RCode: dnsmessage.RCodeServerFailure}
		}
		return dnstest.NXDomain
	})
	call := func(axfr bool) {
		tool := scanTool(mcpConfig{allow: []string{"example.test"}, dnsServer: srv.Addr, maxQueries: 100, rate: 1000,
			maxDuration: time.Minute, timeout: 2 * time.Second, maxCalls: 10, axfr: axfr})
		callReport(t, func() (string, bool) {
			r := tool.Call(t.Context(), json.RawMessage(`{"domain": "example.test", "words": ["broken"], "types": ["A", "NS"]}`))
			return r.Text, r.IsError
		})
	}
	call(false)
	if n := srv.QueriesFor("ns1.example.test", dnsmessage.TypeA); n != 0 {
		t.Errorf("without -axfr the scan resolved the name server host %d times", n)
	}
	call(true)
	if n := srv.QueriesFor("ns1.example.test", dnsmessage.TypeA); n == 0 {
		t.Error("with -axfr the delegation check did not run")
	}
}
