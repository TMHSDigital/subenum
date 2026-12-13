package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/labzone"
	"github.com/TMHSDigital/subenum/internal/libhook"
	"github.com/TMHSDigital/subenum/internal/mcp"
	"github.com/TMHSDigital/subenum/internal/scan"
	"github.com/TMHSDigital/subenum/pkg/subenum"
)

// mcpReport is what lab_scan and scan return, as JSON.
type mcpReport struct {
	Domain     string      `json:"domain"`
	Scenario   string      `json:"scenario,omitempty"`
	Verdict    string      `json:"verdict"`
	Reason     string      `json:"reason"`
	Error      string      `json:"error,omitempty"`
	Found      int         `json:"found"`
	Results    []mcpResult `json:"results"`
	Outcomes   mcpOutcomes `json:"outcomes"`
	Skipped    int64       `json:"skipped_by_cap,omitempty"`
	NextOffset int         `json:"next_offset,omitempty"` // the offset that continues a scan max_queries cut short
	Excluded   int64       `json:"excluded,omitempty"`
	Retried    int64       `json:"retried,omitempty"`   // retry_inconclusive looked these up again
	Recovered  int64       `json:"recovered,omitempty"` // and these then got an answer
	Backoffs   int64       `json:"rate_backoffs,omitempty"`
	Wildcard   bool        `json:"wildcard,omitempty"`
	Notices    []string    `json:"notices,omitempty"`
	Sources    []mcpSource `json:"sources,omitempty"`
	// ZoneTransfer and Permutation are set when the call asked for them
	// (#405).
	ZoneTransfer *mcpZoneTransfer `json:"zone_transfer,omitempty"`
	NSECWalk     *mcpNSECWalk     `json:"nsec_walk,omitempty"`     // nsec_walk calls only (#475)
	NSEC3Collect *mcpNSEC3Collect `json:"nsec3_collect,omitempty"` // nsec3_collect calls only (#608)
	Permutation  *mcpPermutation  `json:"permutation,omitempty"`
	Lab          *labzone.Score   `json:"lab,omitempty"` // lab_scan only: the score against the scenario (#529)
	PTR          *mcpPTR          `json:"ptr,omitempty"` // ptr calls only (#476)
	MaxQueries   int              `json:"max_queries"`
	Rate         int              `json:"rate,omitempty"`

	stats     subenum.Stats // the scan's
	permFound int           // results the permute pass added (#506)
}

// mcpZoneTransfer is what a call's zone_transfer learned (#405): the names
// the transfers gave, which name servers allowed one, and how the zone
// proves a name does not exist.
type mcpZoneTransfer struct {
	Names   int      `json:"names"`
	Allowed []string `json:"allowed"`
	Denial  string   `json:"denial,omitempty"`
	Error   string   `json:"error,omitempty"`
}

// mcpNSECWalk is what a call's nsec_walk listed (#475): how many names
// the zone's NSEC chain gave, the queries sent to its name servers, and why
// the walk stopped before the whole chain, or did not run.
type mcpNSECWalk struct {
	Names   int    `json:"names"`
	Queries int64  `json:"queries"`
	Stop    string `json:"stop,omitempty"`
	Error   string `json:"error,omitempty"`
}

// mcpNSEC3Collect is what a call's nsec3_collect gathered (#608): the
// hashes of the zone's NSEC3 chain, whether it closed, the candidates whose
// hash it held, which were tested first, the queries sent to the zone's
// name servers, and why the collection stopped early, or did not run.
type mcpNSEC3Collect struct {
	Hashes   int    `json:"hashes"`
	Complete bool   `json:"complete"`
	Matched  int    `json:"matched"`
	Queries  int64  `json:"queries"`
	Stop     string `json:"stop,omitempty"`
	Error    string `json:"error,omitempty"`
}

// mcpPTR is the pass a call's ptr ran after the scan (#476): how many
// public addresses had their PTR records looked up, and how many names
// those gave that were then tested. The names found are among results.
type mcpPTR struct {
	Addresses  int64 `json:"addresses"`
	Candidates int64 `json:"candidates"`
	// Failed counts the addresses whose lookup ended in a timeout, a
	// refusal or a server failure, so their names are unknown (#504).
	Failed int64 `json:"failed,omitempty"`
}

// mcpPermutation is the permutation pass a call's permute ran after the
// scan (#405): variants of the names found, tested within what is left of
// the call's max_queries and time budget.
type mcpPermutation struct {
	Candidates int    `json:"candidates"` // variants not already tested
	Tested     int64  `json:"tested"`
	Found      int    `json:"found"` // names the pass added to results
	Skipped    int64  `json:"skipped_by_cap,omitempty"`
	Verdict    string `json:"verdict"`
	Reason     string `json:"reason"`
	Error      string `json:"error,omitempty"`
}

// mcpSource is what one passive source proposed, or the error it hit.
type mcpSource struct {
	Name      string `json:"name"`
	Names     int    `json:"names"`
	Error     string `json:"error,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

type mcpResult struct {
	Name     string   `json:"name"`
	Records  []string `json:"records"`
	Takeover string   `json:"takeover,omitempty"`
	Internal string   `json:"internal,omitempty"`
}

type mcpOutcomes struct {
	NXDomain         int64 `json:"nxdomain"`
	Timeout          int64 `json:"timeout"`
	Refused          int64 `json:"refused"`
	Other            int64 `json:"other"`
	WildcardFiltered int64 `json:"wildcard_filtered"`
}

// notRunReport reports a scan that cfg's error kept from starting.
func notRunReport(cfg subenum.Config, err error) *mcpReport {
	report := &mcpReport{Domain: cfg.Domain, Results: []mcpResult{}, MaxQueries: cfg.MaxQueries, Rate: cfg.Rate}
	report.Verdict, report.Reason, report.Error = verdictNotRun, "the scan did not start; see error", err.Error()
	return report
}

// noInconclusiveList turns off the engine's list of names without an answer,
// as the CLI does without -inconclusive (#300, #349).
func noInconclusiveList(o *scan.Options) { o.ListInconclusive = false }

// runMCPScan runs one scan and reports it. offset is where cfg.Words starts
// in the call's word list, for the report's next_offset. zoneServer, when
// set, is a lab's server: it receives the queries meant for the zone's own
// name servers (the delegation checks NS in types asks for), as the command
// line's lab mode sends them, so a lab call sends nothing off the machine
// (#515). "" sends them to the name servers' addresses.
func runMCPScan(ctx context.Context, cfg subenum.Config, offset int, zone mcpZoneAccess, perm *libhook.Permutation, order *libhook.NSEC3Order) *mcpReport {
	cfg.Logf = func(string, ...any) {} // standard output carries the protocol
	// The report never lists inconclusive names, so the scan keeps none (#349).
	events, err := libhook.Run[subenum.Config, subenum.Event](ctx, cfg, libhook.Hooks{Tweak: func(o *scan.Options) {
		noInconclusiveList(o)
		o.ZoneServer = zone.server
		// The delegation check of NS names asks the zone's own name
		// servers: only a lab's server, or with the operator's -axfr.
		o.NoParentChecks = zone.server == "" && !zone.allowed
	}, Permute: perm, NSEC3: order})
	if err != nil {
		return notRunReport(cfg, err)
	}
	report := &mcpReport{Domain: cfg.Domain, Results: []mcpResult{}, MaxQueries: cfg.MaxQueries, Rate: cfg.Rate}
	var stats subenum.Stats
	permFound := 0 // results of the permute pass
	for ev := range events {
		switch ev.Kind {
		case subenum.KindResult:
			if slices.Equal(ev.Result.Sources, candidates.FromPermute) {
				permFound++
			}
			r := mcpResult{Name: ev.Result.Name, Records: []string{}, Takeover: ev.Result.Takeover, Internal: ev.Result.Internal}
			for _, rec := range ev.Result.Records {
				r.Records = append(r.Records, rec.Type+" "+rec.Value)
			}
			report.Results = append(report.Results, r)
		case subenum.KindProgress:
			mcp.ReportProgress(ctx, float64(ev.Processed), float64(ev.Total),
				fmt.Sprintf("%d/%d tested, %d found", ev.Processed, ev.Total, ev.Found))
		case subenum.KindNotice:
			report.Notices = append(report.Notices, ev.Message)
		case subenum.KindError:
			// Only a fatal error is the report's error; mcpVerdict reads it
			// as the scan having failed.
			if ev.Fatal && report.Error == "" {
				report.Error = ev.Message
			}
		case subenum.KindDone:
			stats = ev.Stats
		}
	}
	report.stats = stats
	report.permFound = permFound
	report.Found = len(report.Results)
	report.Outcomes = mcpOutcomes{NXDomain: stats.NXDomain, Timeout: stats.Timeout, Refused: stats.Refused, Other: stats.Other, WildcardFiltered: stats.WildcardFiltered}
	report.Skipped = stats.Skipped
	report.Excluded, report.Retried, report.Recovered, report.Backoffs = stats.Excluded, stats.Retried, stats.Recovered, stats.RateBackoffs
	report.Wildcard = stats.Wildcard
	if cfg.PTR {
		report.PTR = &mcpPTR{Addresses: stats.PTRAddresses, Candidates: stats.PTRCandidates, Failed: stats.PTRFailed}
	}
	report.Verdict, report.Reason = mcpVerdict(stats, report.Error, ctx.Err() != nil)
	if report.NextOffset = nextOffset(cfg, stats, offset); report.NextOffset > 0 {
		report.Reason += fmt.Sprintf("; call again with offset %d to test the words after these", report.NextOffset)
	}
	return report
}

// runMCPCall runs a call's scan and, when it asked for permute, the
// permutation pass the library runs after the scan and before the PTR
// pass, as the command line does (#405, #506).
func runMCPCall(ctx context.Context, cfg subenum.Config, offset int, permute bool, zone mcpZoneAccess, order *libhook.NSEC3Order) *mcpReport {
	var perm *libhook.Permutation
	if permute {
		perm = &libhook.Permutation{}
	}
	report := runMCPScan(ctx, cfg, offset, zone, perm, order)
	if permute {
		report.Permutation = permutationReport(ctx, report, perm)
	}
	return report
}

// permutationReport is the report's permutation: what the library's
// permute pass did, in the agent's terms.
func permutationReport(ctx context.Context, report *mcpReport, perm *libhook.Permutation) *mcpPermutation {
	p := &mcpPermutation{Candidates: perm.Candidates, Found: report.permFound}
	for _, n := range perm.Notices {
		report.Notices = append(report.Notices, "permute: "+mcpReasonTerms.Replace(n))
	}
	stats, _ := perm.Stats.(subenum.Stats)
	switch {
	case !perm.Ran:
		p.Verdict, p.Reason = verdictNotRun, "the scan stopped early, so no permutation pass ran"
		return p
	case perm.Candidates == 0:
		p.Verdict, p.Reason = subenum.VerdictComplete, "no variants to test: nothing was found, or every variant was already tested"
		return p
	case perm.Spent:
		p.Skipped = int64(perm.Candidates)
		p.Verdict, p.Reason = subenum.VerdictDegraded, "the scan spent max_queries, so no variant was tested; call again with a larger max_queries or fewer words"
		return p
	}
	p.Tested, p.Skipped = stats.Total(), stats.Skipped
	p.Error = mcpReasonTerms.Replace(perm.Error)
	p.Verdict, p.Reason = mcpVerdict(stats, p.Error, ctx.Err() != nil)
	p.Reason = mcpReasonTerms.Replace(p.Reason)
	if perm.Capped {
		p.Reason += fmt.Sprintf("; the found names give more variants than the %d built", candidates.MaxPermutations)
	}
	return p
}

// mcpReasonTerms renders the Config fields a verdict reason names in the
// terms an agent sees: its own max_queries argument, the operator's
// -max-duration.
var mcpReasonTerms = strings.NewReplacer("MaxQueries", "max_queries", "MaxDuration", "the server's -max-duration")

// mcpVerdict is a scan's verdict for the agent. It is the library's verdict
// (the CLI report's rules, #263) with two additions for a report that has
// no status field: an error before any name was tested is not_run, and an
// error after an otherwise complete scan is unreliable.
func mcpVerdict(stats subenum.Stats, errMsg string, interrupted bool) (verdict, reason string) {
	verdict, reason = stats.Verdict(interrupted)
	switch {
	case interrupted && stats.Total() == 0 && errMsg == "":
		// Cancelled during the preflight or the wildcard probes (#241).
		return verdictNotRun, "the scan was cancelled before testing any name"
	case errMsg != "" && stats.Total() == 0:
		// A wildcard zone, a failed resolver check: nothing was tested.
		return verdictNotRun, "the scan stopped before testing any name; see error"
	case errMsg != "" && verdict == subenum.VerdictComplete:
		return subenum.VerdictUnreliable, "the scan stopped early; see error"
	}
	return verdict, mcpReasonTerms.Replace(reason)
}

func (r *mcpReport) result() mcp.Result {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return mcp.Errorf("encoding the report: %v", err)
	}
	return mcp.Result{Text: string(b), IsError: r.Error != "", Structured: r}
}

// mcpDiffReport is what diff returns, as JSON (#333).
type mcpDiffReport struct {
	Added           []mcpDiffName `json:"added"`
	Missing         []mcpDiffName `json:"missing"`
	Changed         []mcpDiffName `json:"changed"`
	RecordsCompared bool          `json:"records_compared"`
	Notes           []string      `json:"notes"`
}

// mcpDiffName is one name diff reports, with its records in mcpResult's
// "TYPE value" form: current records for added and changed names, previous
// records for missing ones.
type mcpDiffName struct {
	Name            string   `json:"name"`
	Records         []string `json:"records"`
	PreviousRecords []string `json:"previous_records,omitempty"`
}

// mcpDiff compares two result sets for the diff tool.
func mcpDiff(prev, cur baseline, types []string) *mcpDiffReport {
	d := compareBaselines(prev, cur, true, types)
	strs := func(recs []dns.Record) []string {
		out := []string{}
		for _, r := range recs {
			out = append(out, r.Type+" "+r.Value)
		}
		return out
	}
	list := func(names []string, records map[string][]dns.Record, previous map[string][]dns.Record) []mcpDiffName {
		out := []mcpDiffName{}
		for _, name := range names {
			n := mcpDiffName{Name: name, Records: strs(records[name])}
			if previous != nil {
				n.PreviousRecords = strs(previous[name])
			}
			out = append(out, n)
		}
		return out
	}
	r := &mcpDiffReport{
		Added:           list(d.added, cur.records, nil),
		Missing:         list(d.missing, prev.records, nil),
		Changed:         list(d.changed, cur.records, prev.records),
		RecordsCompared: d.compared,
		Notes: []string{"Missing names were in previous but not in current. Nothing was looked up, so they are unverified: " +
			"a name may be missing because the later scan did not try it or did not complete, not because it is gone."},
	}
	if !d.compared {
		r.Notes = append(r.Notes, "Records were not compared because a result set has none (text format): changed is empty.")
	}
	return r
}

func (r *mcpDiffReport) result() mcp.Result {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return mcp.Errorf("encoding the report: %v", err)
	}
	return mcp.Result{Text: string(b), Structured: r}
}

// mcpDiffSchema is diff's outputSchema: mcpDiffReport as JSON Schema.
// TestMCPDiffSchemaCoversTheReport keeps the two in step.
var mcpDiffSchema = json.RawMessage(`{
  "type": "object",
  "properties": {
    "added": {"type": "array", "items": ` + mcpDiffNameSchema + `, "description": "names in current but not in previous"},
    "missing": {"type": "array", "items": ` + mcpDiffNameSchema + `, "description": "names in previous but not in current; unverified, since nothing was looked up"},
    "changed": {"type": "array", "items": ` + mcpDiffNameSchema + `, "description": "names in both whose records differ"},
    "records_compared": {"type": "boolean", "description": "false when a result set has no records, so changed is empty"},
    "notes": {"type": "array", "items": {"type": "string"}}
  },
  "required": ["added", "missing", "changed", "records_compared", "notes"]
}`)

// mcpDiffNameSchema is mcpDiffName as JSON Schema.
const mcpDiffNameSchema = `{
      "type": "object",
      "properties": {
        "name": {"type": "string"},
        "records": {"type": "array", "items": {"type": "string"}, "description": "\"TYPE value\": current records, or previous ones for a missing name"},
        "previous_records": {"type": "array", "items": {"type": "string"}, "description": "changed names only"}
      },
      "required": ["name", "records"]
    }`

// mcpReportSchema is the outputSchema of scan and lab_scan: mcpReport as
// JSON Schema (#270). TestMCPReportSchemaCoversTheReport keeps the two in
// step.
var mcpReportSchema = json.RawMessage(`{
  "type": "object",
  "properties": {
    "domain": {"type": "string"},
    "scenario": {"type": "string", "description": "lab_scan only"},
    "verdict": {"enum": ["complete", "degraded", "unreliable", "not_run"]},
    "reason": {"type": "string"},
    "error": {"type": "string"},
    "found": {"type": "integer"},
    "results": {"type": "array", "items": {
      "type": "object",
      "properties": {
        "name": {"type": "string"},
        "records": {"type": "array", "items": {"type": "string"}, "description": "\"TYPE value\", such as \"A 192.0.2.10\""},
        "takeover": {"type": "string"},
        "internal": {"type": "string"}
      },
      "required": ["name", "records"]
    }},
    "outcomes": {"type": "object", "properties": {
      "nxdomain": {"type": "integer"},
      "timeout": {"type": "integer"},
      "refused": {"type": "integer"},
      "other": {"type": "integer"},
      "wildcard_filtered": {"type": "integer"}
    }},
    "skipped_by_cap": {"type": "integer"},
    "next_offset": {"type": "integer", "description": "max_queries left words untested: call again with the same words and this offset to test the following ones"},
    "excluded": {"type": "integer"},
    "retried": {"type": "integer"},
    "recovered": {"type": "integer"},
    "rate_backoffs": {"type": "integer"},
    "wildcard": {"type": "boolean"},
    "notices": {"type": "array", "items": {"type": "string"}},
    "sources": {"type": "array", "items": {
      "type": "object",
      "properties": {"name": {"type": "string"}, "names": {"type": "integer"}, "error": {"type": "string"}, "truncated": {"type": "boolean", "description": "the source hit one of its limits: its names were used, but some hosts may be missing"}},
      "required": ["name", "names"]
    }},
    "zone_transfer": {"type": "object", "description": "zone_transfer calls only", "properties": {
      "names": {"type": "integer", "description": "names the transfers gave; each was looked up like a word"},
      "allowed": {"type": "array", "items": {"type": "string"}, "description": "name servers that allowed a full zone transfer: anyone can list the zone, a finding in itself"},
      "denial": {"enum": ["nsec", "nsec3", "none"], "description": "how the zone proves a name does not exist; nsec means anyone can list every name by walking the zone"},
      "error": {"type": "string"}
    }, "required": ["names", "allowed"]},
    "nsec_walk": {"type": "object", "description": "nsec_walk calls only", "properties": {
      "names": {"type": "integer", "description": "names the NSEC chain listed; each was looked up like a word"},
      "queries": {"type": "integer", "description": "queries sent to the zone's name servers, the lookups that found them included; they came out of max_queries"},
      "stop": {"type": "string", "description": "why the walk ended before listing the whole zone, or did not run (an NSEC3 or unsigned zone cannot be walked)"},
      "error": {"type": "string"}
    }, "required": ["names", "queries"]},
    "nsec3_collect": {"type": "object", "description": "nsec3_collect calls only", "properties": {
      "hashes": {"type": "integer", "description": "hashed names gathered from the zone's NSEC3 chain"},
      "complete": {"type": "boolean", "description": "the chain closed: hashes is every name of the zone"},
      "matched": {"type": "integer", "description": "candidates whose hash the chain holds; they were tested first"},
      "queries": {"type": "integer", "description": "queries sent to the zone's name servers, the lookups that found them included; they came out of max_queries"},
      "stop": {"type": "string", "description": "why the collection ended before the chain closed, or did not run (a zone signed with plain NSEC, or unsigned, has no NSEC3 chain)"},
      "error": {"type": "string"}
    }, "required": ["hashes", "complete", "matched", "queries"]},
    "permutation": {"type": "object", "description": "permute calls only: the pass over variants of the names found", "properties": {
      "candidates": {"type": "integer", "description": "variants not already tested"},
      "tested": {"type": "integer"},
      "found": {"type": "integer", "description": "names the pass added to results"},
      "skipped_by_cap": {"type": "integer"},
      "verdict": {"enum": ["complete", "degraded", "unreliable", "not_run"]},
      "reason": {"type": "string"},
      "error": {"type": "string"}
    }, "required": ["candidates", "tested", "found", "verdict", "reason"]},
    "ptr": {"type": "object", "description": "ptr calls only: the pass over the names the found addresses' PTR records gave", "properties": {
      "addresses": {"type": "integer", "description": "public addresses whose PTR records were looked up"},
      "candidates": {"type": "integer", "description": "names under the domain those gave that were then tested; the ones that resolved are in results"},
      "failed": {"type": "integer", "description": "addresses whose reverse lookup timed out, was refused or failed, so their names are unknown; absent when 0"}
    }, "required": ["addresses", "candidates"]},
    "lab": {"type": "object", "description": "lab_scan only: the results scored against the names the scenario defines", "properties": {
      "defined": {"type": "integer", "description": "names the scenario defines"},
      "found": {"type": "integer", "description": "of them, the names in results"},
      "missed": {"type": "array", "items": {"type": "object", "properties": {"name": {"type": "string"}, "types": {"type": "array", "items": {"type": "string"}, "description": "the record types the name holds: a lookup of one finds it"}}, "required": ["name", "types"]}, "description": "defined names the call did not find"},
      "failing": {"type": "array", "items": {"type": "string"}, "description": "names the scenario makes time out or fail, which no call can find"},
      "undefined": {"type": "array", "items": {"type": "string"}, "description": "results the scenario does not define: false positives"}
    }, "required": ["defined", "found"]},
    "max_queries": {"type": "integer"},
    "rate": {"type": "integer"}
  },
  "required": ["domain", "verdict", "reason", "found", "results", "outcomes", "max_queries"]
}`)

// mcpZoneAccess says where a call's queries for the zone's own name servers
// may go: to a lab's server, which answers for the zone, or, with allowed
// (the operator's -axfr), to the name servers themselves. Neither, and the
// scan sends them none.
type mcpZoneAccess struct {
	server  string
	allowed bool
}
