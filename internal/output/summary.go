package output

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/labzone"
)

// SummarySchema versions the Summary object. Fields may be added without a
// bump; renaming or removing one, or changing its meaning, bumps it (#70).
const SummarySchema = 1

// Summary is the machine-readable run-quality report: what was scanned, how
// many queries were sent, how every lookup ended, and a verdict on how far the
// results can be trusted. It is written by -stats and, in jsonl format, as the
// last line of the output.
type Summary struct {
	Type        string          `json:"type"` // always "summary"
	Schema      int             `json:"schema"`
	Tool        string          `json:"tool"`
	Version     string          `json:"version"`
	Started     time.Time       `json:"started"`
	DurationMs  int64           `json:"duration_ms"`
	Simulated   bool            `json:"simulated"`
	Seed        uint64          `json:"seed,omitempty"`
	Resolver    string          `json:"resolver,omitempty"`
	Zone        string          `json:"zone,omitempty"`      // -simulate-zone scenario; Resolver is then its local server (#76)
	Transport   string          `json:"transport,omitempty"` // udp, tls or https (#86)
	RateLimit   int             `json:"rate_limit"`
	QueriesSent int64           `json:"queries_sent"`
	AchievedQPS float64         `json:"achieved_qps"`
	Verdict     string          `json:"verdict"`
	Reason      string          `json:"reason"`
	Targets     []TargetSummary `json:"targets"`
	// Resolvers is the -r pool's per-resolver accounting; Resolver is then
	// the trusted resolver every pool hit was re-validated against.
	Resolvers []dns.ResolverStats `json:"resolvers,omitempty"`
	// Diff counts the -diff changes against the previous results file.
	Diff *DiffSummary `json:"diff,omitempty"`
}

// DiffSummary is the -diff part of a Summary (#84). Removed stays 0 when the
// run was not complete, because missing names may only be failed lookups.
// A previous name this run did not find is looked up again: only NXDOMAIN
// counts as removed; StillResolving names were not among this run's
// candidates, and Unverified ones could not be looked up (#110).
type DiffSummary struct {
	Previous       string `json:"previous"`
	Added          int    `json:"added"`
	Removed        int    `json:"removed"`
	Changed        int    `json:"changed,omitempty"` // -diff-records: names whose records changed (#189)
	StillResolving int    `json:"still_resolving,omitempty"`
	Unverified     int    `json:"unverified,omitempty"`
}

// TargetSummary is one scanned domain's part of a Summary.
type TargetSummary struct {
	Domain      string   `json:"domain"`
	Status      string   `json:"status"` // ok, failed, skipped, interrupted, not_run
	Error       string   `json:"error,omitempty"`
	Processed   int64    `json:"processed"`
	Total       int64    `json:"total"`
	Found       int64    `json:"found"`
	Outcomes    Outcomes `json:"outcomes"`
	QueriesSent int64    `json:"queries_sent"`
	SkippedCap  int64    `json:"skipped_by_cap"`
	// StoppedBy names the budget that skipped candidates: "queries"
	// (-max-queries) or "duration" (-max-duration, #190). Empty when none did.
	StoppedBy string `json:"stopped_by,omitempty"`
	// BranchesSkipped counts the found parents of a -recursive scan whose
	// wildcard check was inconclusive, so their children were not tested;
	// FollowDropped the -follow-records targets past the limit that were
	// not looked up; Unfiltered is set when -force scanned without wildcard
	// filtering because the root's wildcard check failed. Each makes the
	// verdict at least degraded (#568).
	BranchesSkipped int64 `json:"branches_skipped,omitempty"`
	FollowDropped   int64 `json:"follow_dropped,omitempty"`
	Unfiltered      bool  `json:"unfiltered,omitempty"`
	Takeover        int64 `json:"takeover_candidates,omitempty"` // results with a takeover hint
	// Internal counts results with a loopback, private, link-local,
	// unspecified or CGNAT address (#218).
	Internal int64 `json:"internal_addresses,omitempty"`
	// Retried counts the inconclusive names -retry-inconclusive looked up
	// again, and Recovered the ones that then got an answer (#217); the
	// outcomes already count those under their new outcome.
	Retried   int64 `json:"retried,omitempty"`
	Recovered int64 `json:"recovered,omitempty"`
	// RateBackoffs counts how often -auto-rate halved the rate, and
	// FinalRate is the rate it ended at in queries per second (#220).
	RateBackoffs int64 `json:"rate_backoffs,omitempty"`
	FinalRate    int64 `json:"final_rate,omitempty"`
	// Permutation is the -permute pass, when one ran (#72).
	Permutation *PermutationSummary `json:"permutation,omitempty"`
	// CTNames counts the Certificate Transparency names -ct added as
	// candidates and seeds; CTError says why the lookup failed (#130).
	CTNames int    `json:"ct_names,omitempty"`
	CTError string `json:"ct_error,omitempty"`
	// Sources has one entry per passive source asked (-ct, -sources): the
	// names it added as candidates and seeds, or why its lookup failed
	// (#193). ct_names and ct_error repeat the ct entry.
	Sources []SourceSummary `json:"sources,omitempty"`
	// AXFRAllowed lists the name servers that allowed an -axfr zone
	// transfer (a misconfiguration), AXFRNames counts the names it added as
	// candidates and seeds, and AXFRError says why no transfer could be
	// tried (#85). A refusal is the correct configuration, not an error.
	AXFRAllowed []string `json:"axfr_allowed,omitempty"`
	AXFRNames   int      `json:"axfr_names,omitempty"`
	AXFRError   string   `json:"axfr_error,omitempty"`
	// AXFRFound counts the results a zone transfer had proposed (#273).
	AXFRFound int `json:"axfr_found,omitempty"`
	// NSECNames counts the names an -nsec-walk listed, NSECFound the
	// results it had proposed, and NSECStop says why the walk stopped
	// before it listed the whole zone, or why it did not run (#437).
	NSECNames int    `json:"nsec_names,omitempty"`
	NSECFound int    `json:"nsec_found,omitempty"`
	NSECStop  string `json:"nsec_stop,omitempty"`
	// ParentChecks counts the names that failed with SERVFAIL under -type
	// NS whose delegation was asked of the zone's own name servers, and
	// ParentQueries the queries that took (queries_sent includes them): a
	// subzone whose every name server is gone is found this way (#406).
	ParentChecks  int64 `json:"parent_checks,omitempty"`
	ParentQueries int64 `json:"parent_queries,omitempty"`
	// RecordsFound counts the results -follow-records found: names a found
	// name's CNAME, MX or NS record pointed at (#432).
	RecordsFound int `json:"records_found,omitempty"`
	// PTRAddresses counts the public addresses -ptr looked up, PTRQueries
	// the PTR queries that took (queries_sent includes them and the scan of
	// the names), PTRNames the names under the target the answers gave that
	// were tested, PTRProcessed the lookups the scan of them did, and PTRFound
	// the ones that resolved (#436). PTRFailed counts the addresses whose
	// reverse lookup ended in a timeout, a refusal or a server failure, so
	// their names are unknown (#504).
	PTRAddresses int   `json:"ptr_addresses,omitempty"`
	PTRFailed    int   `json:"ptr_failed,omitempty"`
	PTRQueries   int64 `json:"ptr_queries,omitempty"`
	PTRNames     int   `json:"ptr_names,omitempty"`
	PTRProcessed int64 `json:"ptr_processed,omitempty"`
	PTRFound     int   `json:"ptr_found,omitempty"`
	// ZoneDenial is how the zone proves a name does not exist, from the
	// DNSSEC probe of -axfr or -nsec-walk: "nsec" (walkable: every name can be listed), "nsec3" or
	// "none" (unsigned) (#234).
	ZoneDenial  string `json:"zone_denial,omitempty"`
	PoolHits    int64  `json:"pool_hits,omitempty"`   // -r: names a pool resolver said exist
	Confirmed   int64  `json:"confirmed,omitempty"`   // pool hits the trusted resolver confirmed
	Unconfirmed int64  `json:"unconfirmed,omitempty"` // pool hits the trusted resolver denied
	// DNSServers is each -dns-server list member's accounting, in list
	// order; absent with a single server (#567).
	DNSServers []dns.ServerStats `json:"dns_servers,omitempty"`
	Wildcard   bool              `json:"wildcard"`
	// Lab scores a -simulate-zone run against the names the scenario
	// defines (#529); absent outside a lab and with -lab-score=false.
	Lab *labzone.Score `json:"lab,omitempty"`
	// NSEC3 is what -nsec3-collect gathered of the zone's NSEC3 chain
	// (#477); absent without it.
	NSEC3       *NSEC3Summary `json:"nsec3,omitempty"`
	Fingerprint []dns.Record  `json:"wildcard_fingerprint,omitempty"`
	Verdict     string        `json:"verdict"`
	Reason      string        `json:"reason"`
}

// SourceSummary is one passive source's contribution to a target (#193).
type SourceSummary struct {
	Name  string `json:"name"`            // -sources name: ct, wayback, certspotter, otx
	Names int    `json:"names"`           // names it added as candidates and seeds
	Found int    `json:"found"`           // results it had proposed, whoever else did too (#273)
	Error string `json:"error,omitempty"` // why the lookup failed; the scan went on without it
	// Truncated reports that the source stopped at one of its limits: its
	// names were used, but some hosts may be missing (#272).
	Truncated bool `json:"truncated,omitempty"`
}

// PermutationSummary counts a target's -permute pass. Processed and
// QueriesSent are the pass's own; the target's queries_sent includes them, and
// its verdict is the worse of the two passes' (#298).
type PermutationSummary struct {
	Seeds       int    `json:"seeds"`
	Candidates  int    `json:"candidates"`
	Found       int    `json:"found"`
	Processed   int64  `json:"processed,omitempty"`
	QueriesSent int64  `json:"queries_sent,omitempty"`
	Verdict     string `json:"verdict,omitempty"`
}

// Outcomes counts how each lookup ended. SERVFAIL and other errors Go's
// resolver does not distinguish are counted under Other.
type Outcomes struct {
	Resolved         int64 `json:"resolved"`
	NXDomain         int64 `json:"nxdomain"`
	Timeout          int64 `json:"timeout"`
	Refused          int64 `json:"refused"`
	Other            int64 `json:"other"`
	WildcardFiltered int64 `json:"wildcard_filtered"`
	Excluded         int64 `json:"excluded"` // out of scope (-exclude); never queried
}

// Summary writes s as the final line of jsonl output (stdout and the -o
// file). Other formats ignore it; use -stats for those.
func (w *Writer) Summary(s Summary) {
	if w.format != FormatJSONL {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	data, err := json.Marshal(s)
	if err != nil {
		_, _ = fmt.Fprintf(w.errOut(), "Error: encoding summary: %v\n", err)
		return
	}
	if w.stdout {
		w.clearProgressLocked()
		_, _ = fmt.Fprintf(w.stdOut(), "%s\n", data)
	}
	if w.outWriter != nil {
		_, _ = fmt.Fprintf(w.outWriter, "%s\n", data)
	}
}

// WriteNamesFile writes names to path, one per line, atomically
// (-inconclusive, #217).
func WriteNamesFile(path string, names []string) error {
	var b strings.Builder
	for _, n := range names {
		b.WriteString(n)
		b.WriteByte('\n')
	}
	return WriteFile(path, []byte(b.String()))
}

// WriteSummaryFile writes s as indented JSON to path, atomically.
func WriteSummaryFile(path string, s Summary) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return WriteFile(path, append(data, '\n'))
}

// NSEC3Summary is a target's -nsec3-collect outcome (#477).
type NSEC3Summary struct {
	Hashes     int    `json:"hashes"`            // hashed names gathered from the chain
	Complete   bool   `json:"complete"`          // the chain closed: Hashes is every name of the zone
	Matched    int    `json:"matched"`           // candidates whose hash the chain holds, tested first
	Found      int    `json:"found"`             // of the results, those the chain held
	Iterations int    `json:"iterations"`        // the zone's extra hash iterations
	Salt       string `json:"salt,omitempty"`    // the zone's salt, hex; absent for none
	OptOut     bool   `json:"opt_out,omitempty"` // the zone uses opt-out: unsigned delegations are not in the chain
	Queries    int64  `json:"queries"`           // queries the collection sent
	Stop       string `json:"stop,omitempty"`    // why it stopped before the chain closed, or did not run
}
