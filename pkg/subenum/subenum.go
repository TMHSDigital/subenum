// Package subenum embeds subenum's subdomain enumeration engine in other Go
// programs. It is the same engine the command-line tool runs: a worker pool
// over a wordlist, wildcard fingerprinting and filtering, per-second query
// pacing, retries, a reliability guard and per-outcome accounting.
//
// Scan is the simplest entry point and returns everything a finished scan
// found. Run streams results, notices and progress as they happen.
//
// Only enumerate domains you own or have permission to test. Simulate
// produces synthetic results without sending any DNS queries, which is what
// examples and tests should use.
//
// This package follows semantic versioning from v1.0.0. Until then it may
// change between minor releases; the command-line interface is stable.
//
// The package is part of subenum and under its licence, the GNU General
// Public License version 3 (see LICENSE): a program that links it and is
// distributed comes under the GPL's terms.
package subenum

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TMHSDigital/subenum/data"
	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/checkpoint"
	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/libhook"
	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/passes"
	"github.com/TMHSDigital/subenum/internal/permute"
	"github.com/TMHSDigital/subenum/internal/ptrpass"
	"github.com/TMHSDigital/subenum/internal/scan"
	"github.com/TMHSDigital/subenum/internal/validate"
	"github.com/TMHSDigital/subenum/internal/wordlist"
)

// Defaults applied to a Config's zero values. They are the command line's
// defaults too; TestDefaultsMatchTheCLI keeps them in step.
const (
	DefaultResolver    = "8.8.8.8:53"
	DefaultConcurrency = 100
	DefaultTimeout     = time.Second
	DefaultAttempts    = 1
	DefaultHitRate     = 15
)

// Config describes one scan. Every zero value selects the default above, so
// Config{Domain: "example.com"} is a complete configuration.
type Config struct {
	// Domain is the apex to enumerate under, for example "example.com". A
	// URL, a trailing dot, a port or an internationalized name are
	// normalized the way the command line normalizes them.
	Domain string

	// Words are the subdomain labels to try, one label per entry ("www"),
	// or a dotted path to enumerate deeper ("api.eu"). Blank entries, "#"
	// comments, duplicates and entries too long to form a legal name are
	// dropped. Nil uses DefaultWords. An empty, non-nil list tests no
	// words, only the names Sources and ServiceNames add (#527); without
	// either, it is ErrNoWords.
	Words []string

	// Resolver is the DNS server every lookup goes to: "ip:port",
	// "tls://host[:853]" for DNS over TLS, or "https://host/path" for DNS
	// over HTTPS. Empty means DefaultResolver. A comma-separated list of up
	// to three servers of one transport takes the lookups in turn, a failing
	// one skipped for a while (#531).
	Resolver string

	// ResolverPool spreads candidate lookups over several resolvers ("ip",
	// "ip:port", "tls://host[:port]" or "https://host/path", as Resolver
	// takes them), which is faster but less trustworthy
	// than one server. Every name a pool member reports is re-checked
	// against Resolver, and only Resolver's answer is reported. Preflight
	// and wildcard probes always use Resolver.
	ResolverPool []string

	// RatePerResolver caps the DNS queries per second sent to each
	// ResolverPool member; Rate still caps the total, so the stricter limit
	// wins. 0 is unlimited. Ignored without a ResolverPool.
	RatePerResolver int

	// Concurrency is the number of workers looking up names at once.
	Concurrency int

	// Timeout bounds one lookup of one record type.
	Timeout time.Duration

	// Attempts is the number of tries per name. 1 does not retry. Only
	// failures (timeouts, SERVFAIL, REFUSED) are retried, never an answer
	// saying the name does not exist.
	Attempts int

	// Rate caps DNS queries per second on the wire across all workers,
	// counting every record type, retry and wildcard probe. 0 is
	// unlimited. Pace scans of resolvers you do not own.
	Rate int

	// Types are the record types to look up: "A", "AAAA", "CNAME", "NS",
	// "MX", "TXT", "SRV" and "HTTPS". Nil looks up A and AAAA. CNAME, NS,
	// SRV and HTTPS (an AliasMode target) are what populate Result.Takeover.
	Types []string

	// Recursive enumerates Words again under every name that is found,
	// down to Depth levels.
	Recursive bool

	// Depth is the deepest level a recursive scan reaches. 1, the default,
	// does not recurse. Each level multiplies the candidate count by
	// len(Words), or by len(RecursiveWords) when it is set, so set
	// MaxQueries as well.
	Depth int

	// FollowRecords also looks up the names under the domain that a found
	// name's CNAME, MX, NS or HTTPS records point at, once each, unless they are
	// already candidates, within MaxQueries. Their results' Sources are
	// "records" (#432).
	FollowRecords bool

	// ServiceNames also looks up a built-in list of about 50 service names
	// ("_sip._tcp", "_autodiscover._tcp", "_ldap._tcp", ...) under the
	// domain, after Words and the Sources' names, as the CLI's -srv does
	// (#419). It needs "SRV" among Types. Their results' Sources are "srv",
	// or "wordlist" too when Words has the name.
	ServiceNames bool

	// PTR adds a pass after the scan, as the CLI's -ptr does (#436): the PTR
	// records of the public addresses found are looked up, and the names
	// under the domain they give are tested like any candidate, unless they
	// were candidates or found already, so a stale PTR record is never
	// reported. Their results' Sources are "ptr". The PTR queries go to
	// Resolver (or the ResolverPool), are paced by Rate, stop at
	// MaxDuration, and are sent for at most MaxQueries addresses; reverse
	// names Exclude rules out are not asked. The names tested count toward
	// MaxQueries with the scan's. The pass is skipped when the scan failed,
	// was cancelled or ran out of MaxDuration. It needs "A" or "AAAA" among
	// Types, and is ignored when Simulate is set. KindProgress events start
	// again for the pass, and the final Stats count both.
	PTR bool

	// RecursiveWords are the labels a recursive scan tries under each name
	// it finds, at depth 2 and below, cleaned like Words. Nil uses Words;
	// a short list makes deep recursion affordable (#403).
	RecursiveWords []string

	// MaxQueries caps how many candidate names are tested. 0 is unlimited.
	MaxQueries int

	// MaxDuration is a time budget, counted from when Run starts but not
	// including the preflight and wildcard probes sent before the first
	// candidate lookup, so Run can take longer than MaxDuration. Once it
	// runs out no new name is looked up, lookups already under way finish,
	// and the names left are counted in Stats.Skipped with Stats.Expired
	// set. 0 is unlimited.
	MaxDuration time.Duration

	// AutoRate keeps a scan going when its resolver starts failing: when
	// more than a fifth of the last 200 lookups failed, the query rate is
	// halved (from the rate reached so far when Rate is 0), up to six times
	// and down to 5 per second, and raised again once lookups succeed. A
	// KindNotice event with NoticeRate reports each change. Only when it
	// can slow down no further does the reliability guard apply.
	AutoRate bool

	// RetryInconclusive looks up once more, after every candidate has been
	// tried, each name whose lookup timed out, was refused or failed. The
	// retry goes to Resolver. A name that then resolves is reported like any
	// other, but not expanded by Recursive. Stats.Retried and
	// Stats.Recovered count the pass; Stats.Inconclusive lists the names
	// still without an answer, with or without it.
	RetryInconclusive bool

	// Sources propose extra candidates before the scan, such as
	// CertificateTransparency(), WaybackMachine(), CertSpotter(), OTX()
	// and ZoneTransfer(): their
	// names are added after Words and looked up like any other, so a stale
	// name is never reported. Each is asked once; one that fails sends a KindNotice event
	// with NoticeSource and the scan goes on without it. Ignored when
	// Simulate is set.
	Sources []Source

	// ResumeFrom continues a stopped scan from the Stats.Checkpoint it set
	// (#609): its results are sent again first, then the candidates it did
	// not get to are tested, and the final Stats count both parts as one
	// scan. The other settings must be the ones it ran with, or the scan is
	// refused with ErrCheckpointMismatch; those that only pace a scan may
	// differ. Sources are not asked again: the names they gave the stopped
	// scan are reused, so the candidates are the same. It cannot be used
	// with NSEC3Collect, whose chain is not saved.
	ResumeFrom Checkpoint

	// TakeoverProviders adds takeover-prone services to the built-in list
	// that Result.Takeover's "provider:<name>" hints come from. An entry for
	// a suffix already listed replaces it, and a Name of "-" removes the
	// suffix. The longest matching suffix wins.
	TakeoverProviders []TakeoverProvider

	// TakeoverProvidersOnly uses TakeoverProviders alone, without the
	// built-in list.
	TakeoverProvidersOnly bool

	// Exclude lists names that are out of scope and are never queried.
	// "mail.example.com" excludes one name; "*.corp.example.com" excludes
	// a whole branch.
	Exclude []string

	// Force scans a domain whose DNS answers every name (a wildcard zone)
	// instead of refusing. Results matching the wildcard fingerprint are
	// still dropped and counted in Stats.WildcardFiltered.
	Force bool

	// NoAbort keeps scanning when more than a fifth of lookups fail.
	// Without it the scan stops early and Stats.Aborted is set, because a
	// resolver that is failing cannot be distinguished from a domain whose
	// names do not exist. With it, Run still sends the reliability
	// warning as a KindError event, but the scan finishes and Scan
	// returns no error for it.
	NoAbort bool

	// Simulate invents results instead of sending DNS queries, for demos,
	// examples and tests. HitRate and Seed apply only to simulated scans.
	Simulate bool

	// HitRate is the percentage of names a simulated scan reports as
	// resolved, 1 to 100.
	HitRate int

	// Seed makes a simulated scan reproducible: the same seed and words
	// give the same results. 0 picks a random seed.
	Seed uint64

	// Verbose logs every lookup through Logf.
	Verbose bool

	// Logf receives verbose lines when Verbose is set. Nil writes them to
	// standard error.
	Logf func(format string, args ...any)
}

// TakeoverProvider is a takeover-prone service for Config.TakeoverProviders:
// CNAME targets under Suffix (".example-cdn.net", the leading dot optional)
// belong to Name ("example-cdn": lowercase letters, digits and hyphens).
type TakeoverProvider struct {
	Suffix string
	Name   string
}

// Record is one DNS record behind a result.
type Record struct {
	Type  string // "A", "AAAA", "CNAME", "NS", "MX", "TXT", "SRV" or "HTTPS"
	Value string // an address, a CNAME target, a name server, "<preference> <host>" (MX), a text (TXT), "<priority> <weight> <port> <target>" (SRV) or "<priority> <target> [alpn=<ids>] [port=<n>]" (HTTPS)
}

// Result is a subdomain that resolved.
type Result struct {
	// Name is the full subdomain, such as "www.example.com".
	Name string

	// Records are the records it resolved to. A result found through a
	// CNAME carries the alias and the addresses it leads to.
	Records []Record

	// Takeover is a hint that a CNAME (or an AliasMode HTTPS record)
	// points somewhere unclaimed:
	// "dangling" (the target does not resolve), "provider:<name>" (the
	// target belongs to a known hosting provider) or "dangling:<name>"
	// (both); or "dangling-ns" when the name is delegated to a name server
	// that does not resolve, or "dangling-srv" when an SRV target does not
	// resolve. It is derived only from DNS, so it is a lead to verify by
	// hand, not a finding. Empty unless Types includes "CNAME", "NS", "SRV"
	// or "HTTPS".
	Takeover string

	// Internal names the most notable non-public scope among the
	// addresses: "loopback", "unspecified", "link-local", "private"
	// (RFC 1918 or fc00::/7) or "cgnat" (100.64.0.0/10). A public name
	// that answers with one leaks internal addressing. Empty when every
	// address is public, and always empty in a simulated scan.
	Internal string

	// Partial is set when a lookup of one of Types failed (timeout,
	// refusal or other error) on every attempt while another type
	// answered, so Records may lack records of the failed type.
	Partial bool

	// Sources names what proposed the name (#273): "records" alone for a
	// name FollowRecords took from another result's records (#432),
	// otherwise "wordlist" for Words
	// (and, with Recursive, an entry below a found name), and each of
	// Config.Sources that returned it. A source is named by its Name()
	// string method when it has one ("ct", "wayback", "certspotter" and "otx" for
	// the built-in ones), else as "Sources[i]", its index in Config.Sources. Several
	// sources are listed in the order of Config.Sources, after "wordlist".
	Sources []string
}

// Stats accounts for every candidate name a finished scan looked up.
type Stats struct {
	// Outcomes. Each candidate name lands in exactly one of these.
	Found            int64 // resolved and reported
	NXDomain         int64 // the resolver said the name does not exist
	Timeout          int64 // no answer in time
	Refused          int64 // the resolver refused to answer
	Other            int64 // any other failure, such as SERVFAIL
	WildcardFiltered int64 // resolved, but matched the wildcard fingerprint

	QueriesSent int64 // DNS queries sent, retries included; 0 when simulated
	Skipped     int64 // candidates left untested because MaxQueries or MaxDuration was reached
	Excluded    int64 // candidates left untested because Exclude covered them
	Takeover    int64 // results carrying a Takeover hint
	Internal    int64 // results with an Internal address scope
	Partial     int64 // results marked Partial

	// ParentChecks counts the names that failed with SERVFAIL, with NS
	// among Types, whose delegation was asked of the zone's own name
	// servers, and ParentQueries the queries that took; QueriesSent
	// includes them. A subzone whose every name server is gone is found
	// this way, as a Result with a dangling-ns Takeover hint.
	ParentChecks  int64
	ParentQueries int64

	// WordsDone is how far the scan got through its candidates in order,
	// Words first and then the names the Sources added: every candidate
	// before this index was tested or ruled out by Exclude. After a scan
	// MaxQueries stopped, it is where a scan of the rest starts, whatever
	// else used the budget (names FollowRecords added are tested ahead of
	// the words).
	WordsDone int64

	// PTRAddresses counts the addresses Config.PTR looked up, and
	// PTRCandidates the names their PTR records gave that were then tested
	// (the outcome counters above include them). QueriesSent includes the
	// PTR queries. PTRFailed counts the addresses whose PTR lookup ended,
	// after Attempts tries, in a timeout, a refusal or a server failure:
	// the names they would have given are unknown, and from 1% of the
	// addresses Verdict is at least degraded. PTRExpired is set when
	// MaxDuration ran out before every address was looked up, which makes
	// Verdict at least degraded too, as on the command line (#506).
	PTRAddresses  int64
	PTRCandidates int64
	PTRFailed     int64
	PTRExpired    bool

	// SourcesFailed names the Config.Sources whose lookup failed, the way
	// Result.Sources names them; the scan went on without their names. A
	// failed source makes Verdict at least degraded, and unreliable when
	// no candidate was left to test (#563).
	SourcesFailed []string

	// Checkpoint is set when MaxDuration, a reliability abort or a cancelled
	// context stopped the scan before its candidates ran out (#609): pass it
	// as Config.ResumeFrom to test the rest. Nil when the scan's main pass
	// finished, or it ordered its candidates with NSEC3Collect.
	Checkpoint Checkpoint

	// Work left untested that the scan only announced as an Event notice
	// (#568); each makes Verdict at least degraded. BranchesSkipped counts
	// the found names of a Recursive scan whose wildcard check was
	// inconclusive, so the names under them were not tested; FollowDropped
	// the FollowRecords targets past the scan's limit that were not looked
	// up; Unfiltered is set when the target's wildcard check failed and
	// Force scanned without filtering, so results may hold wildcard
	// answers.
	BranchesSkipped int64
	FollowDropped   int64
	Unfiltered      bool

	PoolHits    int64 // names a ResolverPool member reported
	Confirmed   int64 // of those, the ones Resolver confirmed
	Unconfirmed int64 // of those, the ones Resolver said do not exist

	// Aborted reports that the reliability guard stopped the scan early,
	// so the results are incomplete and the negatives mean nothing.
	Aborted bool

	// Expired reports that MaxDuration ran out before every candidate was
	// tested; Skipped counts the ones left.
	Expired bool

	// Wildcard reports that the domain answers every name. Only Force
	// lets such a scan run.
	Wildcard bool

	// WildcardFingerprint is the answer the wildcard gives, learned from
	// random probes. Empty when there is no wildcard.
	WildcardFingerprint []Record

	// Retried counts the names Config.RetryInconclusive looked up again,
	// and Recovered the ones that then got an answer; the outcome counters
	// above already count those under their new outcome.
	Retried   int64
	Recovered int64

	// Inconclusive lists, sorted, the names whose lookup still timed out,
	// was refused or failed when the scan ended: their existence is
	// unknown. Feed them to another scan to try again.
	Inconclusive []string

	// RateBackoffs counts how often AutoRate halved the rate, and
	// FinalRate is the rate in queries per second when the scan ended
	// (0 = unlimited). Both are 0 without AutoRate.
	RateBackoffs int64
	FinalRate    int64
}

// Total returns the number of candidate names that were looked up and
// classified.
func (s Stats) Total() int64 {
	return s.Found + s.NXDomain + s.Timeout + s.Refused + s.Other + s.WildcardFiltered
}

// Kind says which fields of an Event are set.
type Kind int

// Event kinds.
const (
	// KindResult reports one resolved subdomain in Event.Result.
	KindResult Kind = iota
	// KindProgress reports how far the scan has got, in Event.Processed,
	// Event.Total and Event.Found.
	KindProgress
	// KindNotice reports something worth telling the user, in
	// Event.Message, categorized by Event.Notice.
	KindNotice
	// KindError reports in Event.Message a problem serious enough to stop
	// the scan: the domain is out of scope, the resolver failed a
	// preflight check, the domain is a wildcard zone and Force is not
	// set, or the reliability guard gave up. Few or no results follow.
	// The exception is the reliability guard under Config.NoAbort: its
	// warning arrives as a KindError, and the scan then runs to the end.
	// Event.Fatal tells the two apart.
	KindError
	// KindDone is always the last event, and reports Event.Stats. It
	// arrives whether the scan completed, never started, was stopped by
	// the reliability guard or was cancelled through the context.
	KindDone
)

// String names a kind.
func (k Kind) String() string {
	switch k {
	case KindResult:
		return "result"
	case KindProgress:
		return "progress"
	case KindNotice:
		return "notice"
	case KindError:
		return "error"
	case KindDone:
		return "done"
	}
	return "unknown"
}

// Notice categorizes a KindNotice event, so a consumer can act on it without
// reading the message.
type Notice int

// Notice categories.
const (
	// NoticeNone is the zero value, used by events that are not notices.
	NoticeNone Notice = iota
	// NoticeWildcard means the domain answers every name, or that the
	// wildcard check itself failed under Force.
	NoticeWildcard
	// NoticeCap means MaxQueries or MaxDuration was reached and candidates
	// were skipped.
	NoticeCap
	// NoticeCeiling means a recursive scan could generate a very large
	// number of queries.
	NoticeCeiling
	// NoticeSkip means one recursive branch was not expanded.
	NoticeSkip
	// NoticeRate means AutoRate changed the query rate.
	NoticeRate
	// NoticeSource means a Config.Sources lookup failed; the scan went on
	// without that source's names.
	NoticeSource
	// NoticePTR means Config.PTR's pass left something out: addresses
	// MaxQueries or MaxDuration kept it from looking up, or names it could
	// not test because MaxQueries was spent.
	NoticePTR
	// NoticeResolver means a server of a Resolver list failed several
	// lookups in a row and is skipped for a while; the message names it.
	NoticeResolver
)

// String names a notice category.
func (n Notice) String() string {
	switch n {
	case NoticeWildcard:
		return "wildcard"
	case NoticeCap:
		return "cap"
	case NoticeCeiling:
		return "ceiling"
	case NoticeSkip:
		return "skip"
	case NoticeRate:
		return "rate"
	case NoticeSource:
		return "source"
	case NoticePTR:
		return "ptr"
	case NoticeResolver:
		return "resolver"
	}
	return "none"
}

// Event is one update from a running scan.
type Event struct {
	Kind Kind

	// Result is the subdomain found, on KindResult.
	Result Result

	// Notice categorizes a KindNotice event.
	Notice Notice

	// Message is the human-readable text of a KindNotice or KindError
	// event.
	Message string

	// Processed, Total and Found report progress on KindProgress. Total
	// grows during a recursive scan as new branches are queued, so treat
	// it as an estimate.
	Processed int64
	Total     int64
	Found     int64

	// Stats is the final accounting, on KindDone.
	Stats Stats

	// Stopped is set on KindDone when the scan ended before testing any
	// candidate, after a KindError (the domain is out of scope, a wildcard
	// zone without Force, a failed resolver check) or because ctx was
	// cancelled during those checks. Stats then covers only the checks.
	Stopped bool

	// Fatal is set on a KindError that ends the scan. The one KindError
	// without it is the reliability guard's warning under Config.NoAbort.
	Fatal bool

	// Failed is set on KindDone when the scan failed: a fatal KindError
	// was sent, or the reliability guard stopped the scan. A scan cancelled
	// through the context has not failed.
	Failed bool
}

// DefaultWords returns the bundled wordlist: the most common subdomain labels,
// from SecLists' top-5000 list, already normalized and deduplicated.
// Config.Words defaults to it. The returned slice is a fresh copy, safe to
// append to or filter.
func DefaultWords() []string {
	return slices.Clone(defaultWords())
}

// defaultWords parses the bundled list once; callers must not modify it.
var defaultWords = sync.OnceValue(func() []string {
	lines, err := wordlist.ReadLinesFrom(strings.NewReader(data.Subdomains5k))
	if err != nil {
		// The list is compiled into the binary, so this cannot fail.
		panic("subenum: reading the bundled wordlist: " + err.Error())
	}
	words, _, _ := wordlist.Build(lines, "")
	return words
})

// Permutations returns second-pass candidates for names a scan already found,
// the same ones the CLI's -permute tries: api suggests api-dev, dev-api,
// dev.api, api2 and so on. Each seed is a name relative to the apex, such as
// "api" for api.example.com or "api.us" for api.us.example.com; its leftmost
// label is permuted and the rest kept. words are combined with each seed
// label; nil selects the CLI's built-in list of environment, version and role
// names. Candidates that are not valid DNS names are left out. The result is
// relative to the apex, like Config.Words, sorted and duplicate-free, so it
// can be passed as the Words of a follow-up scan. It sends no DNS queries.
func Permutations(seeds, words []string) []string {
	if words == nil {
		words = permute.Words
	}
	return permute.Generate(seeds, words, nil)
}

// doneGrace is how long Run's forwarder waits to hand over the final event
// after ctx is cancelled, when the caller may have stopped reading.
var doneGrace atomic.Int64 // a time.Duration; atomic so tests can change it while forwarders run

func init() { doneGrace.Store(int64(time.Second)) }

// ErrNoWords is returned when a Config's wordlist has no usable entries and
// no Sources or ServiceNames add names to test instead (#527).
var ErrNoWords = errors.New("subenum: wordlist has no usable entries")

// Run starts a scan and streams its events. The channel ends with exactly one
// KindDone event and is then closed, so a range loop over it always sees the
// final Stats. Problems with cfg itself are reported before the scan starts,
// as an error and no channel.
//
// Read the channel until it closes, or cancel ctx: the usual
// `for ev := range events { ... break ... }` with a deferred cancel is safe.
// While ctx is live, an unread channel pauses the scan once its buffer
// fills. Once ctx is cancelled the scan stops and never waits for the
// caller: results nobody reads may be dropped, and a caller that keeps
// reading still gets KindDone with the counts so far. Every goroutine the
// scan started exits within about a second of cancellation, whether or not
// the channel is read (#112).
func Run(ctx context.Context, cfg Config) (<-chan Event, error) {
	return run(ctx, cfg, libhook.Hooks{})
}

// subenum mcp reaches run through internal/libhook, to change engine
// settings Config does not expose (#349, #367).
func init() { libhook.Register(run) }

// run is Run with a front end's hooks: h.Tweak, if set, applied to the
// engine's options, and h.Permute, if set, a permute pass (#506).
func run(ctx context.Context, cfg Config, h libhook.Hooks) (<-chan Event, error) {
	internal, err := cfg.options()
	if err != nil {
		return nil, err
	}
	if h.Tweak != nil {
		h.Tweak(&internal)
	}
	// A stopped scan can be continued (#609): its Checkpoint holds the
	// sources' names, so an NSEC3 chain, which orders the candidates and is
	// not saved, and the MCP server's hooks rule it out.
	labels := sourceLabels(cfg.Sources)
	settings := settingsDigest(cfg, internal, labels)
	entriesDigest := checkpoint.EntryDigest(internal.Entries)
	canSave := h.Permute == nil && h.NSEC3 == nil && !slices.ContainsFunc(cfg.Sources, func(s Source) bool { _, ok := s.(collectSource); return ok })
	var saved *savedScan
	if len(cfg.ResumeFrom) > 0 {
		if !canSave {
			return nil, errors.New("subenum: ResumeFrom cannot be used with NSEC3Collect, whose chain is not saved")
		}
		if saved, err = loadCheckpoint(cfg.ResumeFrom, settings); err != nil {
			return nil, err
		}
		if internal.Simulate {
			// The rest is simulated with the stopped scan's seed.
			if cfg.Seed != 0 && cfg.Seed != saved.Seed {
				return nil, ErrCheckpointMismatch
			}
			internal.Seed = saved.Seed
		}
	}
	out := make(chan Event, 64)
	go func() {
		defer close(out)
		var cands *candidates.Set // nil: every result is the wordlist's
		// A Domain that Exclude rules out is refused by the scan before any
		// query, so its sources are not asked either (#372).
		inScope := !scan.TargetOutOfScope(cfg.Exclude, internal.Domain)
		sources := len(cfg.Sources) > 0 && !cfg.Simulate
		var sourcesFailed []string          // Stats.SourcesFailed (#563)
		sourceGave := map[string][]string{} // each source's names, for a Checkpoint (#609)
		var chain *dns.NSEC3Chain           // what orders the candidates (#608)
		if h.NSEC3 != nil {
			chain = h.NSEC3.Chain
		}
		if (sources || cfg.ServiceNames || chain != nil) && inScope {
			// Joined by the command line's code: each source's names in
			// the order of Sources, then the service names (#419, #472).
			plan := candidates.Plan{ServiceNames: cfg.ServiceNames}
			if sources {
				var collected *dns.NSEC3Chain
				srcs := cfg.Sources
				if saved != nil {
					srcs = resumeSources(srcs, saved.Target.Sources)
				}
				plan.Sources, sourcesFailed, collected = sourceNames(ctx, out, srcs, internal.Domain, scan.Excluder(cfg.Exclude))
				if saved != nil {
					sourcesFailed = saved.Failed
				}
				for _, p := range plan.Sources {
					sourceGave[p.Source] = p.Names
				}
				if chain == nil {
					chain = collected
				}
			}
			cands, _ = candidates.Assemble(internal.Domain, internal.Entries, nil, plan)
			if chain != nil {
				// The candidates the chain holds are tested first, and name
				// nsec3; none is added or skipped, as on the command line
				// (#477).
				entries, extra := cands.Lists()
				first, matched, _ := passes.NSEC3Matches(ctx, internal.Domain, entries, extra, chain, scan.Excluder(cfg.Exclude))
				cands.AddUnseeded(candidates.NSEC3, matched)
				internal.First = first
				if h.NSEC3 != nil {
					h.NSEC3.Matched = len(first)
				}
			}
			// The names stay apart from Words: no copy of the list (#365).
			internal.Entries, internal.Extra = cands.Lists()
		}
		// The passes after the scan run in the command line's order:
		// permute, then PTR (#506).
		ptr := cfg.PTR && !cfg.Simulate && inScope
		permute := h.Permute != nil && inScope
		var found *foundLog // what the later passes read; nil without one
		if ptr || permute {
			found = &foundLog{}
		}
		var kept []output.Result  // the main pass's results, for a Checkpoint
		var pass *checkpoint.Pass // the stopped scan's part, when resuming
		restored := map[string]bool{}
		if saved != nil {
			pass = restore(ctx, out, &internal, &saved.Target, found, restored)
			kept = slices.Clone(saved.Target.Results)
		}
		var refound checkpoint.Refound
		keep := func(ev scan.Event, srcs []string) bool {
			if restored[ev.Result.Subdomain] {
				// Found again past the resume point: counted once (#156).
				refound.Add(ev.Result)
				return false
			}
			if canSave {
				kept = append(kept, output.Result{Result: ev.Result, Sources: slices.Clone(srcs)})
			}
			return true
		}
		var done scan.Event
		if left, ok := passes.Remaining(internal.MaxQueries, passProcessed(pass)); pass != nil && !ok {
			// The stopped scan spent MaxQueries: nothing is left to test.
			done = pass.Event()
		} else {
			if pass != nil && internal.MaxQueries > 0 {
				internal.MaxQueries = left
			}
			in := make(chan scan.Event, 64)
			go scan.Run(ctx, internal.Config, in)
			// scan.Run always ends with exactly one EventDone (#99), so the
			// channel ends with exactly one KindDone too.
			done = relay(ctx, out, in, found, func(ev scan.Event) []string {
				if ev.Followed {
					return candidates.FromRecords // FollowRecords (#432)
				}
				return cands.SourcesOf(ev.Result.Subdomain)
			}, keep)
			if pass != nil {
				done = pass.Merge(checkpoint.WithoutRefound(done, refound))
			}
		}
		// A scan stopped before its candidates ran out can go on (#609).
		var cp Checkpoint
		switch {
		case !canSave:
		case done.Stopped && saved != nil && ctx.Err() != nil:
			cp = cfg.ResumeFrom // stopped again before testing a name: as it was
		case !done.Stopped && (done.Stats.Expired || done.Stats.Aborted || ctx.Err() != nil):
			cp = newCheckpoint(settings, internal.Seed, sourcesFailed, internal.Domain, entriesDigest, kept, sourceGave, done)
		}
		last := translate(done)
		// What the passes before PTR tested, out of MaxQueries, their
		// wildcard check and fingerprints.
		before := passesBefore{spent: done.Processed, wildcard: done.WildcardCheck, fingerprints: [][]dns.Record{done.Stats.Fingerprint}}
		mayFollow := passMayFollow(ctx, done)
		if permute && mayFollow {
			perm := permutePass(ctx, out, internal, done, found, cands, h.Permute, chain)
			before.spent += perm.Processed
			before.fingerprints = append(before.fingerprints, perm.Stats.Fingerprint)
			if perm.WildcardCheck != nil {
				before.wildcard = perm.WildcardCheck
			}
			// A failed pass ends the run there, as on the command line.
			mayFollow = mayFollow && !perm.Failed && !perm.Stats.Aborted && !perm.Stats.Expired && ctx.Err() == nil
		}
		if ptr && mayFollow {
			var pass ptrCounts
			done, pass = ptrPass(ctx, out, internal, done, found, before)
			last = translate(done)
			last.Stats.PTRAddresses, last.Stats.PTRCandidates, last.Stats.PTRFailed = pass.addresses, pass.candidates, pass.failed
			last.Stats.PTRExpired = pass.expired
		}
		last.Stats.SourcesFailed = sourcesFailed
		last.Stats.Checkpoint = cp
		forward(ctx, out, last)
	}()
	return out, nil
}

// relay forwards a scan's events to the caller, each result with the
// sources of names it, and returns the EventDone that ended it instead of
// forwarding it. found, when non-nil, keeps what the results resolved to.
func relay(ctx context.Context, out chan<- Event, in <-chan scan.Event, found *foundLog, sources func(scan.Event) []string, keep func(scan.Event, []string) bool) (done scan.Event) {
	for ev := range in {
		if ev.Kind == scan.EventDone {
			done = ev
			continue
		}
		e := translate(ev)
		if e.Kind == KindResult {
			srcs := sources(ev)
			if keep != nil && !keep(ev, srcs) {
				continue
			}
			// A copy: the sets are shared by every result that has the same
			// sources, in every scan of the process, and a caller is free
			// to edit what it is handed (#541).
			e.Result.Sources = slices.Clone(srcs)
			if found != nil {
				found.names = append(found.names, ev.Result.Subdomain)
				found.records = append(found.records, ev.Result.Records)
			}
		}
		forward(ctx, out, e)
	}
	return done
}

// forward hands ev to the caller. Before cancellation it waits for the
// caller to read. After it, it never blocks the engine, which must be
// drained to finish: other events are dropped when the buffer is full, and
// the final event waits at most doneGrace for a reader.
func forward(ctx context.Context, out chan<- Event, ev Event) {
	if ctx.Err() == nil {
		select {
		case out <- ev:
			return
		case <-ctx.Done():
		}
	}
	if ev.Kind != KindDone {
		select {
		case out <- ev:
		default:
		}
		return
	}
	timer := time.NewTimer(time.Duration(doneGrace.Load()))
	defer timer.Stop()
	select {
	case out <- ev:
	case <-timer.C:
	}
}

// Scan runs a scan to completion and returns everything it found, in the
// order the names resolved.
//
// An error means the results are incomplete or absent: the context was
// cancelled, the domain is a wildcard zone and Force is not set, the resolver
// failed its preflight check, too many lookups were failing and the
// reliability guard stopped the scan, or Words gave no candidates and every
// one of Sources failed, so nothing was tested (#563). The results and Stats gathered up to
// that point come back alongside it, so a partial scan can still be reported.
func Scan(ctx context.Context, cfg Config) ([]Result, Stats, error) {
	events, err := Run(ctx, cfg)
	if err != nil {
		return nil, Stats{}, err
	}
	var results []Result
	var stats Stats
	var failure string
	// cut is whether a context that has ended cut the scan short. A scan
	// that had finished when the context ended is complete, and its
	// results are not an error (#541).
	cut := true
	for ev := range events {
		switch ev.Kind {
		case KindResult:
			results = append(results, ev.Result)
		case KindError:
			// The reliability guard's warning under NoAbort is not fatal:
			// the scan runs to completion and is a success.
			if ev.Fatal && failure == "" {
				failure = ev.Message
			}
		case KindDone:
			stats = ev.Stats
			cut = cutShort(ev, cfg.PTR)
		}
	}
	switch {
	case ctx.Err() != nil && cut:
		return results, stats, ctx.Err()
	case failure != "":
		// The engine's wording names the specific problem.
		return results, stats, fmt.Errorf("subenum: scanning %s: %s", cfg.Domain, failure)
	case stats.Aborted:
		return results, stats, fmt.Errorf("subenum: scanning %s: stopped early, too many lookups were failing", cfg.Domain)
	case len(stats.SourcesFailed) > 0 && len(stats.SourcesFailed) == len(cfg.Sources) && stats.Total() == 0:
		// Words was empty and no source gave a name to test (#563).
		return results, stats, fmt.Errorf("subenum: scanning %s: no candidates to test: every source failed (%s)", cfg.Domain, strings.Join(stats.SourcesFailed, ", "))
	}
	return results, stats, nil
}

// cutShort reports whether a scan whose context ended, and whose last event
// is done, may have left candidates untested: it stopped in its first
// checks, or tested fewer names than it had. With a PTR pass it always may:
// the pass runs after the scan's own count is final, and done does not say
// how far it got.
func cutShort(done Event, ptr bool) bool {
	return ptr || done.Stopped || done.Processed < done.Total
}

// Validate reports the error Run would return for cfg, without starting a
// scan or sending a query: an invalid Domain, Types or Exclude pattern, an
// empty word list, and the other problems with the config itself.
func (c Config) Validate() error {
	_, err := c.options()
	return err
}

// options validates the config, applies defaults and builds the internal
// options. Messages name Config fields, since a library caller has no flags.
func (c Config) options() (scan.Options, error) {
	domain, _, err := validate.NormalizeDomain(c.Domain)
	if err != nil {
		return scan.Options{}, fmt.Errorf("subenum: Domain: %w", err)
	}

	// Only the checks that differ from scan.Options.Validate live here: 0
	// means "use the default" for these fields, so a negative value must be
	// caught before the default replaces it. Every other range is checked
	// once, by Validate below (#414).
	switch {
	case c.Concurrency < 0:
		return scan.Options{}, fmt.Errorf("subenum: Concurrency must not be negative, got %d", c.Concurrency)
	case c.Timeout < 0:
		return scan.Options{}, fmt.Errorf("subenum: Timeout must not be negative, got %s", c.Timeout)
	case c.Attempts < 0:
		return scan.Options{}, fmt.Errorf("subenum: Attempts must not be negative, got %d", c.Attempts)
	case c.Depth < 0:
		return scan.Options{}, fmt.Errorf("subenum: Depth must not be negative, got %d", c.Depth)
	}

	resolver := orDefaultString(c.Resolver, DefaultResolver)
	if normalized, err := validate.NormalizeDNSServer(resolver); err == nil {
		resolver = normalized
	}
	if !c.Simulate {
		if err := validate.DNSServer(resolver); err != nil {
			return scan.Options{}, fmt.Errorf("subenum: Resolver %s: %w", dns.DisplayServer(resolver), err)
		}
	}

	types, err := parseTypes(c.Types)
	if err != nil {
		return scan.Options{}, err
	}
	// The rules that combine settings are shared with the CLI, the TUI and
	// the MCP tools (#581); the wording is the library's.
	combo := scan.Combination{Types: types, ServiceNames: c.ServiceNames, PTR: c.PTR}
	switch err := combo.CheckTypes(); {
	case errors.Is(err, scan.ErrServiceNamesNeedSRV):
		return scan.Options{}, errors.New(`subenum: ServiceNames needs "SRV" among Types`)
	case errors.Is(err, scan.ErrPTRNeedsAddresses):
		return scan.Options{}, errors.New(`subenum: PTR needs "A" or "AAAA" among Types, whose addresses it looks up`)
	}

	words := c.Words
	if words == nil {
		words = DefaultWords()
	}
	entries, _, _ := wordlist.Build(words, domain)
	// NSEC3Collect adds no names to test (#608).
	combo.NoWordlist = len(entries) == 0
	combo.Sources = slices.ContainsFunc(c.Sources, func(s Source) bool { _, orders := s.(collectSource); return !orders })
	if combo.CheckNames() != nil {
		return scan.Options{}, ErrNoWords
	}
	var deep []string
	if c.RecursiveWords != nil {
		if deep, _, _ = wordlist.Build(c.RecursiveWords, domain); len(deep) == 0 {
			return scan.Options{}, fmt.Errorf("%w: RecursiveWords", ErrNoWords)
		}
	}

	seed := c.Seed
	for c.Simulate && seed == 0 {
		seed = rand.Uint64() // as documented, and as the CLI and TUI do (#154)
	}

	opts := scan.Options{
		Config: scan.Config{
			Domain:           domain,
			Entries:          entries,
			RecursiveEntries: deep,
			Concurrency:      orDefault(c.Concurrency, DefaultConcurrency),
			// Whole milliseconds, rounded up, as the CLI's -timeout takes.
			Timeout:       time.Duration(ceilMillis(orDefaultDuration(c.Timeout, DefaultTimeout))) * time.Millisecond,
			DNSServer:     resolver,
			Simulate:      c.Simulate,
			HitRate:       orDefault(c.HitRate, DefaultHitRate),
			Seed:          seed,
			Attempts:      orDefault(c.Attempts, DefaultAttempts),
			Force:         c.Force,
			Types:         types,
			Recursive:     c.Recursive,
			FollowRecords: c.FollowRecords,
			Depth:         orDefault(c.Depth, 1),
			Rate:          c.Rate,
			AutoRate:      c.AutoRate,
			MaxQueries:    c.MaxQueries,
			Exclude:       c.Exclude,
			NoAbort:       c.NoAbort,
			Verbose:       c.Verbose,
			Logf:          dns.Logf(c.Logf),

			RetryInconclusive: c.RetryInconclusive,
			ListInconclusive:  true, // Stats.Inconclusive is part of the API
		},
		MaxDuration:     c.MaxDuration,
		RatePerResolver: c.RatePerResolver,
	}
	if c.MaxDuration > 0 {
		opts.Deadline = time.Now().Add(c.MaxDuration)
	}
	if len(c.TakeoverProviders) > 0 || c.TakeoverProvidersOnly {
		lines := make([]string, 0, len(c.TakeoverProviders))
		for _, p := range c.TakeoverProviders {
			if strings.ContainsAny(p.Suffix+p.Name, " \t\r\n") || p.Suffix == "" || p.Name == "" {
				return scan.Options{}, fmt.Errorf("subenum: TakeoverProviders: invalid entry %+v", p)
			}
			lines = append(lines, p.Suffix+" "+p.Name)
		}
		providers, err := dns.ParseTakeoverProviders(lines, c.TakeoverProvidersOnly)
		if err != nil {
			return scan.Options{}, fmt.Errorf("subenum: TakeoverProviders: %w", err)
		}
		opts.TakeoverProviders = providers
	}

	if len(c.ResolverPool) > 0 {
		if c.Simulate {
			return scan.Options{}, errors.New("subenum: ResolverPool cannot be used with Simulate, which sends no DNS queries")
		}
		pool, err := dns.NewPoolFromLines(c.ResolverPool, opts.Timeout, c.RatePerResolver)
		if errors.Is(err, dns.ErrNoResolvers) {
			return scan.Options{}, errors.New("subenum: ResolverPool lists no resolvers")
		}
		if err != nil {
			return scan.Options{}, fmt.Errorf("subenum: ResolverPool: %w", err)
		}
		opts.Pool = pool
	}

	if err := opts.Validate(); err != nil {
		return scan.Options{}, fmt.Errorf("subenum: %s", fieldNames(err.Error()))
	}
	return opts, nil
}

// parseTypes checks the record types, defaulting to A and AAAA.
func parseTypes(types []string) ([]string, error) {
	if len(types) == 0 {
		return nil, nil
	}
	parsed, err := dns.ParseTypes(strings.Join(types, ","))
	if err != nil {
		return nil, fmt.Errorf("subenum: Types: %w", err)
	}
	return parsed, nil
}

// ceilMillis rounds a duration up to whole milliseconds, the engine's unit,
// so a positive Timeout below 1ms becomes 1ms instead of an invalid 0.
func ceilMillis(d time.Duration) int {
	return int((d + time.Millisecond - 1) / time.Millisecond)
}

func orDefault(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

func orDefaultString(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func orDefaultDuration(v, def time.Duration) time.Duration {
	if v == 0 {
		return def
	}
	return v
}

// fieldNames renders the setting tokens in an engine message as Config
// fields (scan.FieldName). Engine messages refer to settings by token (#100),
// and a library caller has no flags: "Use {force} to scan anyway" reads
// "Use Force to scan anyway".
func fieldNames(msg string) string {
	return scan.Render(msg, scan.FieldName)
}

// translate converts an internal event to the public one.
func translate(ev scan.Event) Event {
	out := Event{
		Message:   fieldNames(ev.Message),
		Processed: ev.Processed,
		Total:     ev.Total,
		Found:     ev.Found,
	}
	switch ev.Kind {
	case scan.EventResult:
		out.Kind = KindResult
		out.Result = Result{Name: ev.Result.Subdomain, Records: records(ev.Result.Records), Takeover: ev.Result.Takeover, Internal: ev.Result.Internal, Partial: ev.Result.Partial}
	case scan.EventProgress:
		out.Kind = KindProgress
	case scan.EventNotice:
		out.Kind = KindNotice
		out.Notice = notice(ev.Notice)
	case scan.EventError:
		out.Kind = KindError
		out.Fatal = ev.Fatal
	case scan.EventDone:
		out.Kind = KindDone
		out.Stats = stats(ev.Stats)
		out.Stopped = ev.Stopped
		out.Failed = ev.Failed
	}
	return out
}

func records(in []dns.Record) []Record {
	if len(in) == 0 {
		return nil
	}
	out := make([]Record, 0, len(in))
	for _, r := range in {
		out = append(out, Record{Type: r.Type, Value: r.Value})
	}
	return out
}

func notice(n scan.NoticeKind) Notice {
	switch n {
	case scan.NoticeWildcard:
		return NoticeWildcard
	case scan.NoticeCap:
		return NoticeCap
	case scan.NoticeCeiling:
		return NoticeCeiling
	case scan.NoticeSkip:
		return NoticeSkip
	case scan.NoticeRate:
		return NoticeRate
	case scan.NoticeResolver:
		return NoticeResolver
	}
	return NoticeNone
}

// Verdicts a finished scan can get from Stats.Verdict, the same ones the
// CLI's run-quality report gives.
const (
	VerdictComplete   = scan.VerdictComplete   // a name missing from the results most likely does not exist
	VerdictDegraded   = scan.VerdictDegraded   // some names were not tested or got no answer
	VerdictUnreliable = scan.VerdictUnreliable // too many lookups failed: a missing name means nothing
)

// Verdict says how far the results of a finished scan can be trusted, by
// the rules of the CLI's run-quality report: VerdictComplete,
// VerdictDegraded or VerdictUnreliable, with the reason in plain words.
// interrupted reports that the scan was cancelled before it ended. The
// reason names Config fields, such as MaxQueries.
func (s Stats) Verdict(interrupted bool) (verdict, reason string) {
	v, r := engineStats(s).Verdict(interrupted)
	if ptrpass.Degraded(s.PTRFailed, s.PTRAddresses) && scan.VerdictRank(v) < scan.VerdictRank(scan.VerdictDegraded) {
		return scan.VerdictDegraded, "PTR pass: " + ptrpass.FailedNote(s.PTRFailed, s.PTRAddresses)
	}
	if s.PTRExpired && scan.VerdictRank(v) < scan.VerdictRank(scan.VerdictDegraded) {
		return scan.VerdictDegraded, "PTR pass: MaxDuration ran out before every address was looked up"
	}
	if len(s.SourcesFailed) > 0 {
		failed := "Sources failed: " + strings.Join(s.SourcesFailed, ", ")
		switch {
		case s.Total() == 0 && s.Excluded == 0 && s.Skipped == 0 && scan.VerdictRank(v) < scan.VerdictRank(scan.VerdictUnreliable):
			return scan.VerdictUnreliable, "no candidates to test; " + failed
		case scan.VerdictRank(v) < scan.VerdictRank(scan.VerdictDegraded):
			return scan.VerdictDegraded, failed
		}
	}
	return v, scan.Render(r, scan.FieldName)
}

// engineStats is the inverse of stats, for the engine's verdict rules.
func engineStats(s Stats) scan.Stats {
	var fp []dns.Record
	if len(s.WildcardFingerprint) > 0 {
		fp = dnsRecords(s.WildcardFingerprint)
	}
	return scan.Stats{
		Found:            s.Found,
		NXDomain:         s.NXDomain,
		Timeout:          s.Timeout,
		Refused:          s.Refused,
		Other:            s.Other,
		WildcardFiltered: s.WildcardFiltered,

		QueriesSent: s.QueriesSent,
		Skipped:     s.Skipped,
		Excluded:    s.Excluded,
		Takeover:    s.Takeover,
		Internal:    s.Internal,
		Partial:     s.Partial,

		ParentChecks:  s.ParentChecks,
		ParentQueries: s.ParentQueries,
		RootDone:      s.WordsDone,

		BranchesSkipped: s.BranchesSkipped,
		FollowDropped:   s.FollowDropped,
		Unfiltered:      s.Unfiltered,

		PoolHits:    s.PoolHits,
		Confirmed:   s.Confirmed,
		Unconfirmed: s.Unconfirmed,

		Aborted:     s.Aborted,
		Expired:     s.Expired,
		Wildcard:    s.Wildcard,
		Fingerprint: fp,

		Retried:      s.Retried,
		Recovered:    s.Recovered,
		Inconclusive: s.Inconclusive,
		RateBackoffs: s.RateBackoffs,
		FinalRate:    s.FinalRate,
	}
}

func stats(s scan.Stats) Stats {
	return Stats{
		Found:            s.Found,
		NXDomain:         s.NXDomain,
		Timeout:          s.Timeout,
		Refused:          s.Refused,
		Other:            s.Other,
		WildcardFiltered: s.WildcardFiltered,

		QueriesSent: s.QueriesSent,
		Skipped:     s.Skipped,
		Excluded:    s.Excluded,
		Takeover:    s.Takeover,
		Internal:    s.Internal,
		Partial:     s.Partial,

		ParentChecks:  s.ParentChecks,
		ParentQueries: s.ParentQueries,
		WordsDone:     s.RootDone,

		BranchesSkipped: s.BranchesSkipped,
		FollowDropped:   s.FollowDropped,
		Unfiltered:      s.Unfiltered,

		PoolHits:    s.PoolHits,
		Confirmed:   s.Confirmed,
		Unconfirmed: s.Unconfirmed,

		Aborted:             s.Aborted,
		Expired:             s.Expired,
		Wildcard:            s.Wildcard,
		WildcardFingerprint: records(s.Fingerprint),

		Retried:      s.Retried,
		Recovered:    s.Recovered,
		Inconclusive: s.Inconclusive,
		RateBackoffs: s.RateBackoffs,
		FinalRate:    s.FinalRate,
	}
}
