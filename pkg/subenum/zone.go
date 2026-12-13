package subenum

import (
	"context"
	"fmt"
	"time"

	"github.com/TMHSDigital/subenum/internal/axfr"
	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/validate"
)

// ZoneOptions configures ProbeZone and ZoneTransfer.
type ZoneOptions struct {
	// Resolver finds the domain's name servers and their addresses, in the
	// forms Config.Resolver accepts. Empty means DefaultResolver. The
	// transfers themselves go to the name servers.
	Resolver string

	// Timeout bounds one lookup and the DNSSEC probe. A transfer is given
	// at least 10 seconds. Zero means DefaultTimeout.
	Timeout time.Duration

	// WalkNSEC makes ProbeZone also walk a zone the probe finds signed
	// with plain NSEC, as the CLI's -nsec-walk does, and list its names in
	// ZoneInfo.Walked (#437). The walk asks the name server that answered
	// the probe, one query per name.
	WalkNSEC bool

	// Rate paces the NSEC walk's queries, and NSEC3Collect's, per second.
	// Zero sends them unpaced.
	Rate int

	// MaxQueries caps the NSEC walk's queries, and NSEC3Collect's. Zero
	// means the built-in cap of 10,000.
	MaxQueries int

	// Attempts is how many times a step of the NSEC walk is sent when the
	// network fails (a timeout, a refused connection), as the CLI's
	// -attempts is for its walk. Each try is paced by Rate and counts
	// toward MaxQueries. Zero means once.
	Attempts int
}

// ZoneInfo is what ProbeZone learned about a domain's zone.
type ZoneInfo struct {
	// Names are the names the transfers gave, relative to the domain
	// ("api", "dev.api"), sorted. They have not been resolved.
	Names []string

	// TransferAllowed lists the name servers that allowed a zone transfer.
	// Anyone can list such a zone; transfers should be limited to the
	// zone's secondaries.
	TransferAllowed []string

	// Denial is how the zone proves a name does not exist: "nsec" (plain
	// NSEC, so anyone can list every name by walking the zone), "nsec3",
	// "none" (no DNSSEC), or "" when no name server answered the probe.
	Denial string

	// Walked are the names the NSEC walk listed, relative to the domain,
	// sorted, with ZoneOptions.WalkNSEC. They have not been resolved.
	Walked []string

	// WalkStop says why the NSEC walk stopped before it listed the whole
	// zone (a loop in the chain, MaxQueries, a failed query), or why it did
	// not run (an NSEC3 or unsigned zone); "" when it listed every name or
	// was not asked for.
	WalkStop string
}

// ProbeZone does what the CLI's -axfr does before a scan: it looks up
// domain's name servers through opts.Resolver and asks each for a full zone
// transfer (AXFR), and one of them how the zone proves a name does not
// exist. Like the CLI, it asks at most 8 name servers and 2 addresses of
// each. Most servers refuse transfers, which is the correct configuration
// and not an error. The queries go to the domain's own name servers and are
// not paced; it sends about four per name server.
//
// The error reports an invalid domain or option, a name server lookup that
// failed, or a cancelled ctx.
func ProbeZone(ctx context.Context, domain string, opts ZoneOptions) (ZoneInfo, error) {
	return probeZone(ctx, domain, opts, nil, false)
}

// probeZone is ProbeZone that neither resolves nor contacts the name servers
// skip reports (#372), nor returns or asks about names it reports in an NSEC
// walk; nil skips none. noTransfer skips the transfers, for NSECWalk.
func probeZone(ctx context.Context, domain string, opts ZoneOptions, skip func(string) bool, noTransfer bool) (ZoneInfo, error) {
	info, _, err := askZone(ctx, domain, opts, skip, axfr.Ask{Transfer: !noTransfer, Walk: opts.WalkNSEC})
	return info, err
}

// askZone checks domain and opts and makes the request ask describes (its
// Transfer, Walk and Collect) of domain's name servers, with opts' bounds,
// skipping what skip reports, as probeZone does. It returns the attempt's
// whole result too, for NSEC3Collect's chain (#608).
func askZone(ctx context.Context, domain string, opts ZoneOptions, skip func(string) bool, ask axfr.Ask) (ZoneInfo, axfr.Result, error) {
	domain, _, err := validate.NormalizeDomain(domain)
	if err != nil {
		return ZoneInfo{}, axfr.Result{}, fmt.Errorf("subenum: domain: %w", err)
	}
	if opts.Timeout < 0 {
		return ZoneInfo{}, axfr.Result{}, fmt.Errorf("subenum: Timeout must not be negative, got %s", opts.Timeout)
	}
	if opts.Rate < 0 || opts.MaxQueries < 0 {
		return ZoneInfo{}, axfr.Result{}, fmt.Errorf("subenum: Rate and MaxQueries must not be negative, got %d and %d", opts.Rate, opts.MaxQueries)
	}
	if opts.Attempts < 0 {
		return ZoneInfo{}, axfr.Result{}, fmt.Errorf("subenum: Attempts must not be negative, got %d", opts.Attempts)
	}
	resolver := orDefaultString(opts.Resolver, DefaultResolver)
	if normalized, err := validate.NormalizeDNSServer(resolver); err == nil {
		resolver = normalized
	}
	if err := validate.DNSServer(resolver); err != nil {
		return ZoneInfo{}, axfr.Result{}, fmt.Errorf("subenum: Resolver %s: %w", dns.DisplayServer(resolver), err)
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	ask.Resolver, ask.Port, ask.Timeout, ask.Skip = resolver, zonePort, timeout, skip
	ask.MaxQueries, ask.Rate, ask.Attempts = opts.MaxQueries, opts.Rate, opts.Attempts
	r := axfr.Try(ctx, domain, ask.Options())
	info := ZoneInfo{Names: r.Names, TransferAllowed: r.Allowed, Denial: string(r.Denial), Walked: r.Walked, WalkStop: r.WalkStop}
	if err := ctx.Err(); err != nil {
		return info, r, err
	}
	if r.Err != "" {
		return info, r, fmt.Errorf("subenum: zone transfer of %s: %s", domain, r.Err)
	}
	return info, r, nil
}

// zonePort is the port transfers go to; tests point it at a local server.
var zonePort = "53"

// ZoneTransfer returns the source behind the CLI's -axfr: the names a full
// zone transfer gives, from ProbeZone. Unlike the passive sources it queries
// the domain's own name servers, and those queries are not paced by
// Config.Rate. A domain whose name servers all refuse gives no names and no
// error.
func ZoneTransfer(opts ZoneOptions) Source {
	return zoneSource(opts)
}

type zoneSource ZoneOptions

// Name labels the source in Result.Sources as the CLI does (#273).
func (zoneSource) Name() string { return candidates.AXFR }

func (z zoneSource) Names(ctx context.Context, domain string) ([]string, error) {
	return z.names(ctx, domain, nil)
}

// names is Names skipping the name servers skip rules out of scope: a scan
// passes its Exclude test (#372).
func (z zoneSource) names(ctx context.Context, domain string, skip func(string) bool) ([]string, error) {
	info, err := probeZone(ctx, domain, ZoneOptions(z), skip, false)
	if err != nil {
		return nil, err
	}
	return info.Names, nil
}

// NSECWalk returns the source behind the CLI's -nsec-walk (#437): the names
// an NSEC walk lists when the domain's zone is signed with plain NSEC, from
// ProbeZone with WalkNSEC set but no transfer. The walk asks the domain's own
// name server, paced by opts.Rate (not Config.Rate) and capped by
// opts.MaxQueries; Config.Exclude applies to it. An NSEC3 or unsigned zone
// gives no names and no error; for an NSEC3 zone, use NSEC3Collect.
func NSECWalk(opts ZoneOptions) Source {
	return walkSource(opts)
}

type walkSource ZoneOptions

// Name labels the source in Result.Sources as the CLI does.
func (walkSource) Name() string { return candidates.NSEC }

func (w walkSource) Names(ctx context.Context, domain string) ([]string, error) {
	return w.names(ctx, domain, nil)
}

// names is Names leaving out what skip rules out of scope: a scan passes
// its Exclude test.
func (w walkSource) names(ctx context.Context, domain string, skip func(string) bool) ([]string, error) {
	opts := ZoneOptions(w)
	opts.WalkNSEC = true
	info, err := probeZone(ctx, domain, opts, skip, true)
	if err != nil {
		return nil, err
	}
	return info.Walked, nil
}

// NSEC3Collect returns the source behind the CLI's -nsec3-collect (#477,
// #608): when the domain's zone is signed with NSEC3, a scan gathers its
// chain of hashed names, with no zone transfer, and hashes every candidate
// (Words, then the other Sources' names) with the zone's parameters. The
// candidates whose hash the chain holds are tested before the rest, and
// their results name "nsec3" among their Sources. It adds no names and
// skips none. The collection asks the domain's own name server about random
// names, never a real one, paced by opts.Rate (not Config.Rate) and capped
// by opts.MaxQueries; Config.Exclude applies to the name servers. A zone
// signed with plain NSEC or unsigned is not collected, which is no error.
//
// Used directly, outside a scan, Names gathers nothing and returns no
// names: the chain only orders a scan's candidates.
func NSEC3Collect(opts ZoneOptions) Source {
	return collectSource(opts)
}

type collectSource ZoneOptions

// Name labels the source in Result.Sources as the CLI does.
func (collectSource) Name() string { return candidates.NSEC3 }

// Names returns no names: see NSEC3Collect.
func (collectSource) Names(context.Context, string) ([]string, error) { return nil, nil }

// chain gathers domain's NSEC3 chain, skipping the name servers skip rules
// out of scope; nil, with no error, when the zone is not signed with NSEC3.
func (c collectSource) chain(ctx context.Context, domain string, skip func(string) bool) (*dns.NSEC3Chain, error) {
	_, r, err := askZone(ctx, domain, ZoneOptions(c), skip, axfr.Ask{Collect: true})
	if err != nil {
		return nil, err
	}
	return r.Chain, nil
}
