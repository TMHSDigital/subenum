package dns

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/TMHSDigital/subenum/internal/validate"
)

// ProviderSuffix maps CNAME targets under Suffix (".example-cdn.net") to a
// takeover-prone service Name ("example-cdn").
type ProviderSuffix struct {
	Suffix string
	Name   string
}

// TakeoverProviders is a list of takeover-prone services, matched by the
// longest CNAME target suffix. nil means the built-in list.
type TakeoverProviders []ProviderSuffix

// builtinProviders maps CNAME target suffixes to services where a dangling
// record has historically allowed a subdomain takeover (after the public
// can-i-take-over-xyz list). A match is only a hint: many such CNAMEs are
// perfectly healthy, and the provider's own response has to be checked by
// hand (#71).
var builtinProviders = TakeoverProviders{
	{Suffix: ".s3.amazonaws.com", Name: "aws-s3"},
	{Suffix: ".s3-website.amazonaws.com", Name: "aws-s3"},
	{Suffix: ".elasticbeanstalk.com", Name: "aws-elasticbeanstalk"},
	{Suffix: ".cloudfront.net", Name: "aws-cloudfront"},
	{Suffix: ".azurewebsites.net", Name: "azure"},
	{Suffix: ".cloudapp.net", Name: "azure"},
	{Suffix: ".cloudapp.azure.com", Name: "azure"},
	{Suffix: ".trafficmanager.net", Name: "azure"},
	{Suffix: ".blob.core.windows.net", Name: "azure"},
	{Suffix: ".azureedge.net", Name: "azure"},
	{Suffix: ".azurefd.net", Name: "azure"},
	{Suffix: ".github.io", Name: "github-pages"},
	{Suffix: ".herokuapp.com", Name: "heroku"},
	{Suffix: ".herokudns.com", Name: "heroku"},
	{Suffix: ".fastly.net", Name: "fastly"},
	{Suffix: ".myshopify.com", Name: "shopify"},
	{Suffix: ".ghost.io", Name: "ghost"},
	{Suffix: ".surge.sh", Name: "surge"},
	{Suffix: ".bitbucket.io", Name: "bitbucket"},
	{Suffix: ".pantheonsite.io", Name: "pantheon"},
	{Suffix: ".zendesk.com", Name: "zendesk"},
	{Suffix: ".netlify.app", Name: "netlify"},
	{Suffix: ".netlify.com", Name: "netlify"},
	{Suffix: ".wordpress.com", Name: "wordpress"},
	{Suffix: ".helpscoutdocs.com", Name: "helpscout"},
	{Suffix: ".unbouncepages.com", Name: "unbounce"},
	{Suffix: ".webflow.io", Name: "webflow"},
	{Suffix: ".ngrok.io", Name: "ngrok"},
	{Suffix: ".readme.io", Name: "readme"},
	{Suffix: ".agilecrm.com", Name: "agilecrm"},
	{Suffix: ".canny.io", Name: "canny"},
	{Suffix: ".animaapp.io", Name: "anima"},
	{Suffix: ".trydiscourse.com", Name: "discourse"},
	// Marked Vulnerable on can-i-take-over-xyz, with the discussion issue
	// there (#449).
	{Suffix: ".airee.ru", Name: "airee"},                    // issues/104
	{Suffix: ".furyns.com", Name: "gemfury"},                // issues/154
	{Suffix: ".helprace.com", Name: "helprace"},             // issues/115
	{Suffix: ".launchrock.com", Name: "launchrock"},         // issues/74
	{Suffix: ".s.strikinglydns.com", Name: "strikingly"},    // issues/58
	{Suffix: ".surveysparrow.com", Name: "surveysparrow"},   // issues/281
	{Suffix: ".read.uberflip.com", Name: "uberflip"},        // issues/150
	{Suffix: ".stats.uptimerobot.com", Name: "uptimerobot"}, // issues/45
	{Suffix: ".worksites.net", Name: "worksites"},           // issues/142
}

// DefaultTakeoverProviders returns a copy of the built-in list.
func DefaultTakeoverProviders() TakeoverProviders { return slices.Clone(builtinProviders) }

// TakeoverProvider returns the built-in takeover-prone service a CNAME target
// belongs to, or "" when it matches none.
func TakeoverProvider(target string) string { return TakeoverProviders(nil).Match(target) }

// Match returns the service a CNAME target belongs to, or "" when it matches
// none. When several suffixes match, the longest wins, so a narrower entry
// overrides a broader one. A nil list matches the built-in providers.
func (p TakeoverProviders) Match(target string) string {
	if p == nil {
		p = builtinProviders
	}
	t := "." + strings.ToLower(strings.TrimSuffix(target, "."))
	name, best := "", 0
	for _, e := range p {
		if len(e.Suffix) > best && strings.HasSuffix(t, e.Suffix) {
			name, best = e.Name, len(e.Suffix)
		}
	}
	return name
}

// providerName is a provider as it may appear in a marker and a SARIF rule
// id: lowercase letters, digits and inner hyphens.
var providerName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// ParseTakeoverProviders reads a -takeover-providers file (#219): one
// "<suffix> <name>" pair per line, such as ".example-cdn.net example-cdn",
// with blank lines and # comments ignored. The suffix may omit its leading
// dot and may be an IDN. A name of "-" removes that suffix instead. Unless
// only is set, the entries extend (or, for a suffix already listed, replace)
// the built-in list. Errors name the 1-based line.
func ParseTakeoverProviders(lines []string, only bool) (TakeoverProviders, error) {
	var out TakeoverProviders
	if !only {
		out = DefaultTakeoverProviders()
	}
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, fmt.Errorf("line %d: want \"<suffix> <name>\", got %q", i+1, line)
		}
		raw, name := strings.TrimPrefix(fields[0], "."), fields[1]
		if strings.ContainsAny(raw, "/:?#@*") {
			return nil, fmt.Errorf("line %d: %q is not a domain suffix", i+1, fields[0])
		}
		domain, _, err := validate.NormalizeDomain(raw)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		suffix := "." + domain
		out = slices.DeleteFunc(out, func(e ProviderSuffix) bool { return e.Suffix == suffix })
		if name == "-" {
			continue
		}
		if !providerName.MatchString(name) {
			return nil, fmt.Errorf("line %d: provider name %q must be lowercase letters, digits and hyphens", i+1, name)
		}
		out = append(out, ProviderSuffix{Suffix: suffix, Name: name})
	}
	if out == nil {
		out = TakeoverProviders{} // an empty -only list matches nothing, unlike nil
	}
	return out, nil
}

// HintsTakeover reports whether a scan of these record types can produce
// takeover hints: CNAME targets, NS delegations, SRV targets (#419) and
// HTTPS alias targets (#438) are what gets checked.
func HintsTakeover(types []string) bool {
	return slices.Contains(types, "CNAME") || slices.Contains(types, "NS") || slices.Contains(types, "SRV") || slices.Contains(types, "HTTPS")
}

// DanglingNS is the takeover marker of a delegated name whose name server
// does not exist (#194).
const DanglingNS = "dangling-ns"

// TakeoverHint inspects a result's CNAME, NS, SRV and HTTPS records and
// returns a takeover marker: "dangling" when the CNAME target does not exist
// (NXDOMAIN), "provider:<name>" when it points at a takeover-prone service,
// "dangling:<name>" when both hold (an AliasMode HTTPS target is checked the
// same way when there is no CNAME, #438), "dangling-ns" (DanglingNS) when the
// name is delegated to a name server that does not exist, and
// "dangling-srv" (DanglingSRV) when an SRV record's target host does not
// exist. A target that exists
// without addresses (NODATA) is not dangling (#362). It returns "" when there
// is nothing suspicious. Targets are resolved with l.Resolver, l.Timeout and
// l.Attempts for DefaultTypes, without logging (l.Types and l.Logf are
// unused); an inconclusive lookup (timeout, SERVFAIL) is not called dangling.
// At most maxHintTargets NS hosts and as many SRV targets are looked up, the
// first in sorted order. It matches the built-in provider list and caches
// nothing.
func TakeoverHint(ctx context.Context, l Lookup, records []Record) string {
	return (&TakeoverCache{}).Hint(ctx, l, records)
}

// forTarget is l as a CNAME target lookup: DefaultTypes, no logging.
func (l Lookup) forTarget() Lookup {
	l.Types, l.Logf = DefaultTypes, nil
	return l
}

// cnameTarget returns the CNAME target among records, or "".
func cnameTarget(records []Record) string {
	target := ""
	for _, r := range records {
		if r.Type == "CNAME" {
			target = r.Value
		}
	}
	return target
}

// marker turns a CNAME target and its lookup outcome into a hint.
func (p TakeoverProviders) marker(target string, outcome Outcome) string {
	provider := p.Match(target)
	switch {
	case outcome == OutcomeNXDomain && provider != "":
		return "dangling:" + provider
	case outcome == OutcomeNXDomain:
		return "dangling"
	case provider != "":
		return "provider:" + provider
	}
	return ""
}

// TakeoverCache is TakeoverHint with one lookup per CNAME target for the
// life of the cache (a scan): many names aliased to the same CDN or SaaS
// host cost one query and one rate slot, not one each (#121). Concurrent
// callers for the same target share the lookup. An inconclusive outcome
// (timeout, SERVFAIL, cancellation) is not kept, so a later name retries.
type TakeoverCache struct {
	// Providers are the takeover-prone services to match; nil is the
	// built-in list (#219).
	Providers TakeoverProviders
	// Skip, when set, reports names that must never be looked up, such as
	// out-of-scope names (#316). A skipped CNAME target still gets its
	// provider match but is never called dangling; a skipped NS host is
	// ignored.
	Skip func(name string) bool
	// Budget, when above zero, is the most target lookups the cache sends.
	// Past it a target not looked up yet is not checked: it is never called
	// dangling, and a CNAME target still gets its provider match.
	Budget int64
	// BudgetSpent, when set, is called once, the first time Budget stops a
	// lookup, so a missing hint is not read as a check that found nothing.
	BudgetSpent func()

	mu        sync.Mutex
	entries   map[string]*takeoverEntry
	lookups   atomic.Int64
	spentOnce sync.Once
}

type takeoverEntry struct {
	done    chan struct{}
	outcome Outcome
}

// maxHintTargets bounds the NS hosts, and the SRV targets, one result's hint
// looks up, as maxDelegationHosts bounds a delegation's: a name with
// hundreds of either is not a real zone.
const maxHintTargets = 16

// Lookups reports how many target lookups the cache sent.
func (c *TakeoverCache) Lookups() int64 { return c.lookups.Load() }

// takeLocked reserves one target lookup within Budget; c.mu is held.
func (c *TakeoverCache) takeLocked() bool {
	if c.Budget > 0 && c.lookups.Load() >= c.Budget {
		return false
	}
	c.lookups.Add(1)
	return true
}

// spent says once, through BudgetSpent, that Budget stopped a lookup.
func (c *TakeoverCache) spent() {
	if c.BudgetSpent != nil {
		c.spentOnce.Do(c.BudgetSpent)
	}
}

// hintTargets returns the hosts target picks out of records, lower case,
// without the trailing dot, repeats or skipped names: the first
// maxHintTargets in sorted order, so the same records check the same hosts.
func (c *TakeoverCache) hintTargets(records []Record, target func(Record) string) []string {
	var hosts []string
	for _, r := range records {
		h := strings.ToLower(strings.TrimSuffix(target(r), "."))
		if h != "" && !slices.Contains(hosts, h) && !c.skip(h) {
			hosts = append(hosts, h)
		}
	}
	slices.Sort(hosts)
	return hosts[:min(len(hosts), maxHintTargets)]
}

// nsHost returns the host of an NS record, or "" for another type.
func nsHost(r Record) string {
	if r.Type != "NS" {
		return ""
	}
	return r.Value
}

// Hint is TakeoverHint through the cache.
func (c *TakeoverCache) Hint(ctx context.Context, l Lookup, records []Record) string {
	// check is the marker of a name that points at target.
	check := func(target string) string {
		if c.skip(target) {
			return c.Providers.marker(target, OutcomeFound)
		}
		return c.Providers.marker(target, c.outcome(ctx, l, target))
	}
	// A CNAME excludes every other record at the name, so its target
	// decides.
	if target := cnameTarget(records); target != "" {
		return check(target)
	}
	// An AliasMode HTTPS record points the name at its target as a CNAME
	// does, so a target that is gone or on a takeover-prone service is the
	// same lead (#438). Unlike a CNAME it sits beside NS and SRV records
	// (at a zone's apex, always), so a target that gives no lead does not
	// end the check (#535).
	if target := httpsAliasTarget(records); target != "" {
		if marker := check(target); marker != "" {
			return marker
		}
	}
	// A delegated name (#194): whoever registers a name server that does
	// not exist answers for the whole subzone. At most maxHintTargets hosts
	// are checked.
	for _, host := range c.hintTargets(records, nsHost) {
		if c.outcome(ctx, l, host) == OutcomeNXDomain {
			return DanglingNS
		}
	}
	// A service whose target host does not exist (#419): whoever registers
	// it receives the service's clients, as with a dangling CNAME. At most
	// maxHintTargets targets are checked.
	for _, target := range c.hintTargets(records, srvTarget) {
		if c.outcome(ctx, l, target) == OutcomeNXDomain {
			return DanglingSRV
		}
	}
	return ""
}

// DanglingSRV is the takeover marker of a service whose SRV target host
// does not exist (#419).
const DanglingSRV = "dangling-srv"

// srvTarget returns the target host of an SRV record ("<priority> <weight>
// <port> <target>"), or "" for another type or the "." that says the
// service is not offered.
func srvTarget(r Record) string {
	if r.Type != "SRV" {
		return ""
	}
	fields := strings.Fields(r.Value)
	if len(fields) != 4 || fields[3] == "." {
		return ""
	}
	return strings.TrimSuffix(fields[3], ".")
}

// skip reports whether name must not be looked up.
func (c *TakeoverCache) skip(name string) bool {
	return c.Skip != nil && c.Skip(strings.TrimSuffix(name, "."))
}

// targetOutcome resolves target (A and AAAA). Go reports a name that exists
// without addresses (NODATA) as not-found, the same as one that does not
// exist, but only the second can be registered by someone else (#362). So a
// negative is checked with one A query whose RCODE tells them apart: NOERROR
// is OutcomeFound (the target exists), NXDOMAIN stays OutcomeNXDomain, and
// anything else is inconclusive.
func targetOutcome(ctx context.Context, l Lookup, target string) Outcome {
	_, outcome := l.forTarget().Resolve(ctx, target)
	if outcome != OutcomeNXDomain {
		return outcome
	}
	return Classify(l.probeExists(ctx, target))
}

// outcome resolves target (A and AAAA) once for the life of the cache.
func (c *TakeoverCache) outcome(ctx context.Context, l Lookup, target string) Outcome {
	key := strings.ToLower(strings.TrimSuffix(target, "."))
	for {
		c.mu.Lock()
		if c.entries == nil {
			c.entries = map[string]*takeoverEntry{}
		}
		e, ok := c.entries[key]
		if !ok {
			if !c.takeLocked() {
				c.mu.Unlock()
				c.spent()
				return OutcomeOther // not checked
			}
			e = &takeoverEntry{done: make(chan struct{})}
			c.entries[key] = e
			c.mu.Unlock()
			e.outcome = targetOutcome(ctx, l, target)
			if e.outcome != OutcomeFound && e.outcome != OutcomeNXDomain {
				c.mu.Lock()
				delete(c.entries, key) // inconclusive: let a later name retry
				c.mu.Unlock()
			}
			close(e.done)
			return e.outcome
		}
		c.mu.Unlock()
		select {
		case <-e.done:
		case <-ctx.Done():
			return OutcomeCanceled
		}
		if e.outcome == OutcomeFound || e.outcome == OutcomeNXDomain {
			return e.outcome
		}
		// The shared lookup was inconclusive and dropped; try again.
		if ctx.Err() != nil {
			return OutcomeCanceled
		}
	}
}
