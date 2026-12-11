// Package axfr tries a full zone transfer of a domain from each of its name
// servers, probes how the zone proves a name does not exist, and walks a
// zone signed with plain NSEC. The CLI's -axfr and -nsec-walk and the
// library's ZoneTransfer, NSECWalk and ProbeZone all run it (#314, #437).
package axfr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TMHSDigital/subenum/internal/dns"
)

// Bounds (#85): a target with many name servers, or name servers with many
// addresses, cannot turn an attempt into a flood.
const (
	MaxServers     = 8
	MinTimeout     = 10 * time.Second
	AddrsPerServer = 2
)

// Options configures one attempt.
type Options struct {
	// Resolver finds the name servers and their addresses, in any form
	// dns.NewResolver accepts.
	Resolver string
	// Port is the port transfers and the denial probe go to; "" is 53.
	Port string
	// Timeout bounds one lookup and the denial probe; a transfer gets at
	// least MinTimeout.
	Timeout time.Duration
	// Info receives findings and unexpected failures; Debug receives detail
	// worth showing only on request. Nil discards them.
	Info, Debug func(format string, args ...any)
	// Skip, when set, reports name server hosts that are out of scope
	// (-exclude): they are neither resolved nor contacted (#372).
	Skip func(host string) bool
	// Server, when set ("host:port"), receives every transfer and the
	// denial probe in place of the name servers' addresses, which are still
	// looked up: a lab run sends them to its local server, so nothing leaves
	// the machine (#434).
	Server string
	// NoTransfer skips the transfers: the name servers are looked up and the
	// denial probed only, for -nsec-walk without -axfr (#437).
	NoTransfer bool
	// Walk, when set, walks the NSEC chain of a zone the probe finds signed
	// with plain NSEC, at the address that answered the probe, with these
	// bounds (#437). Its names are in Result.Walked.
	Walk *dns.WalkOptions
	// Collect, when set, gathers the NSEC3 chain of a zone the probe finds
	// signed with NSEC3, at the address that answered the probe, with these
	// bounds (#477). Its hashes are in Result.Chain.
	Collect *dns.CollectOptions
}

// endpoint is where a request meant for a name server address goes.
func (o Options) endpoint(addr string) string {
	if o.Server != "" {
		return o.Server
	}
	return net.JoinHostPort(addr, o.Port)
}

// Result is what an attempt found.
type Result struct {
	Names   []string   // relative to the target, from every transfer that succeeded, sorted
	Allowed []string   // name servers that allowed the transfer: a misconfiguration
	Tried   int        // name server addresses asked
	Denial  dns.Denial // how the zone proves a name does not exist; "" when no server answered the probe (#234)
	Queries int64      // DNS queries sent: the NS and address lookups, the denial probe, one per transfer and the walk's
	Err     string     // why no transfer could be attempted, such as a failed NS lookup
	// NSEC3 are the zone's NSEC3 hashing parameters, when Denial is nsec3
	// and the probe's answer carried a well-formed record (#477).
	NSEC3 *dns.NSEC3Params

	// Walked are the names an NSEC walk listed, relative to the target,
	// sorted; WalkStop says why the walk ended before it listed the whole
	// zone, or why it did not run (#437). Both are empty unless Options.Walk
	// is set.
	Walked   []string
	WalkStop string
	// WalkResume is where a walk that a network failure ended can go on
	// from, as Options.Walk.After of a later attempt (#482); "" otherwise.
	WalkResume string

	// Chain is what an NSEC3 collection gathered (#477); nil when it did
	// not run, and CollectStop then says why. Both are empty unless
	// Options.Collect is set.
	Chain       *dns.NSEC3Chain
	CollectStop string
}

func logf(f func(string, ...any), format string, args ...any) {
	if f != nil {
		f(format, args...)
	}
}

// probeDenial asks one authoritative address how target proves a name does
// not exist (#234). Plain NSEC means anyone can list the zone by walking it,
// which is reported like an allowed transfer. A failed probe is "" so the
// next address is tried. For an NSEC3 zone it also returns the hashing
// parameters, when the answer's record could be read (#477).
func probeDenial(ctx context.Context, o Options, host, addr, target string) (dns.Denial, *dns.NSEC3Params) {
	d, params, err := dns.ProbeDenial(ctx, o.endpoint(addr), target, o.Timeout)
	if err != nil {
		logf(o.Debug, "-axfr: DNSSEC denial probe to %s (%s): %v", host, addr, err)
		return "", nil
	}
	switch {
	case d == dns.DenialNSEC:
		logf(o.Info, "Zone walkable: %s signs %s with plain NSEC, so anyone can list every name by walking it. NSEC3 would hide them.", host, target)
	case params != nil:
		logf(o.Debug, "-axfr: %s proves absent names with %s (%s); the zone cannot be walked", target, d, params)
	default:
		logf(o.Debug, "-axfr: %s proves absent names with %s; the zone cannot be walked", target, d)
	}
	return d, params
}

// Why NameServers found no name server to ask. A caller tells a failure
// that may pass from a definite answer with errors.Is, not by the message
// (#521).
var (
	// ErrLookupFailed: the NS lookup did not get an answer.
	ErrLookupFailed = errors.New("name server lookup failed")
	// ErrNoNameServers: the answer holds no NS record.
	ErrNoNameServers = errors.New("no name servers found")
)

// NameServer is one of a zone's name servers and its addresses.
type NameServer struct {
	Host  string   // lower case, without the trailing dot
	Addrs []string // at most AddrsPerServer
}

// NameServers looks up target's name servers (at most MaxServers) and their
// addresses through resolver, with o.Timeout per lookup; hosts o.Skip rules
// out are neither resolved nor returned, and neither is a host that does not
// resolve. Each lookup first takes its slots of the rate limiter on ctx
// (dns.WithLimiter), one for the NS lookup and two (A and AAAA) per host, so
// a scan can pace them by -rate (#406). It returns how many queries it sent,
// and why no name server can be asked (nil when some can): the NS lookup
// failed (ErrLookupFailed) or gave none (ErrNoNameServers), none could be
// resolved, or all are out of scope.
func NameServers(ctx context.Context, resolver *net.Resolver, target string, o Options) (servers []NameServer, queries int64, err error) {
	if err := dns.WaitRate(ctx, 1); err != nil {
		return nil, 0, fmt.Errorf("%w: %w", ErrLookupFailed, err)
	}
	lookupCtx, cancel := context.WithTimeout(ctx, o.Timeout)
	found, err := resolver.LookupNS(lookupCtx, target+".")
	cancel()
	queries++
	// Go reports an answer without NS records as a not-found error, not as
	// an empty list, so "no name servers" is told apart by the error (#347).
	var de *net.DNSError
	switch {
	case err == nil && len(found) > 0:
	case err == nil || errors.As(err, &de) && de.IsNotFound:
		return nil, queries, fmt.Errorf("%w for %s", ErrNoNameServers, target)
	default:
		return nil, queries, fmt.Errorf("%w: %w", ErrLookupFailed, err)
	}
	if len(found) > MaxServers {
		found = found[:MaxServers]
	}
	skipped := 0
	// The hosts are resolved at the same time: one after another, eight
	// that are slow or dead to resolve cost eight timeouts before anything
	// else happens (#544). Each still takes its two rate slots first, and
	// what each gave is reported in the order of the NS records.
	type hostLookup struct {
		host  string
		addrs []string
		err   error
		asked bool // its rate slots came before ctx ended
	}
	var lookups []*hostLookup
	var wg sync.WaitGroup
	for _, ns := range found {
		host := strings.ToLower(strings.TrimSuffix(ns.Host, "."))
		if o.Skip != nil && o.Skip(host) {
			logf(o.Debug, "-axfr: skipping name server %s: it is out of scope", host)
			skipped++
			continue
		}
		l := &hostLookup{host: host}
		lookups = append(lookups, l)
		wg.Go(func() {
			if dns.WaitRate(ctx, 2) != nil {
				return
			}
			l.asked = true
			lookupCtx, cancel := context.WithTimeout(ctx, o.Timeout)
			defer cancel()
			// Not net.Resolver.LookupHost, which reads the hosts file (#534).
			l.addrs, l.err = dns.HostAddrs(lookupCtx, resolver, host)
		})
	}
	wg.Wait()
	for _, l := range lookups {
		if !l.asked {
			continue
		}
		queries += 2 // A and AAAA
		if l.err != nil {
			logf(o.Debug, "-axfr: cannot resolve name server %s: %v", l.host, l.err)
			continue
		}
		if len(l.addrs) > AddrsPerServer {
			l.addrs = l.addrs[:AddrsPerServer]
		}
		servers = append(servers, NameServer{Host: l.host, Addrs: l.addrs})
	}
	if len(servers) == 0 && ctx.Err() == nil {
		// Not "every server refused": none was asked (#536).
		if skipped == len(found) {
			return nil, queries, errors.New("all name servers of " + target + " are out of scope")
		}
		return nil, queries, errors.New("none of the name servers of " + target + " could be resolved")
	}
	return servers, queries, nil
}

// Try tries a full zone transfer (AXFR) of target from each of its name
// servers, found through o.Resolver. A server that allows it gives every
// name in the zone in one query; most refuse, which is the correct
// configuration and not reported as an error.
func Try(ctx context.Context, target string, o Options) Result {
	if o.Port == "" {
		o.Port = "53"
	}
	resolver := dns.NewResolver(o.Timeout, o.Resolver)
	defer dns.CloseIdleConnections(resolver)
	var res Result

	servers, queries, err := NameServers(ctx, resolver, target, o)
	res.Queries += queries
	if err != nil {
		res.Err = err.Error()
		return res
	}
	attempts := make([]*attempt, 0, len(servers))
	for _, ns := range servers {
		attempts = append(attempts, &attempt{host: ns.Host, addrs: ns.Addrs})
	}
	// Probe the denial at the first address that answers, in order.
	var probed, probedHost string // the address that answered the probe
	for _, a := range attempts {
		for _, addr := range a.addrs {
			if res.Denial != "" || ctx.Err() != nil {
				break
			}
			// Counted as sent: a truncated answer costs a second query,
			// over TCP (#512).
			var sent atomic.Int64
			res.Denial, res.NSEC3 = probeDenial(dns.WithQueryCounter(ctx, &sent), o, a.host, addr, target)
			res.Queries += max(sent.Load(), 1)
			probed, probedHost = addr, a.host
		}
	}

	// Ask every server at once (#365): one that silently drops TCP/53 costs
	// a whole transfer timeout, and asking them in turn added those up. Each
	// server's addresses are still tried in order, and what each reports is
	// printed in server order once all are done. The NSEC walk runs beside
	// them.
	transferTimeout := max(MinTimeout, o.Timeout)
	var wg sync.WaitGroup
	if !o.NoTransfer {
		for _, a := range attempts {
			wg.Go(func() { a.transfer(ctx, o, target, transferTimeout) })
		}
	}
	var walk dns.WalkResult
	walking := o.Walk != nil && res.Denial == dns.DenialNSEC
	if walking {
		wg.Go(func() { walk = dns.WalkNSEC(ctx, o.endpoint(probed), target, *o.Walk) })
	}
	var chain dns.NSEC3Chain
	collecting := false
	if o.Collect != nil {
		res.CollectStop = collectRefusal(res.Denial, res.NSEC3)
		if collecting = res.CollectStop == ""; collecting {
			wg.Go(func() { chain = dns.CollectNSEC3(ctx, o.endpoint(probed), target, *res.NSEC3, *o.Collect) })
		}
	}
	wg.Wait()
	// The names kept over all servers are bounded like one transfer's, so
	// eight servers cannot add eight times as many candidates.
	names := map[string]struct{}{}
	capped := false
	for _, a := range attempts {
		for _, l := range a.logs {
			logf(l.f, "%s", l.msg)
		}
		res.Tried += a.tried
		res.Queries += int64(a.tried)
		if a.allowed {
			res.Allowed = append(res.Allowed, a.host)
			for _, n := range a.got {
				n = strings.TrimSuffix(n, "."+target)
				if _, ok := names[n]; !ok && len(names) >= dns.MaxTransferNames {
					capped = true
					break
				}
				names[n] = struct{}{}
			}
			a.got = nil
		}
	}
	if capped {
		logf(o.Info, "-axfr: the transfers gave more than %d names; only the first %d are used", dns.MaxTransferNames, dns.MaxTransferNames)
	}
	for n := range names {
		res.Names = append(res.Names, n)
	}
	sort.Strings(res.Names)
	if o.Walk != nil {
		res.walkReport(o, walking, walk, probedHost, target)
	}
	if o.Collect != nil {
		res.collectReport(o, collecting, chain, probedHost, target)
	}
	return res
}

// collectRefusal says why an NSEC3 collection cannot run on a zone that
// proves names absent by denial with params, or "" when it can (#477).
func collectRefusal(denial dns.Denial, params *dns.NSEC3Params) string {
	switch {
	case denial == dns.DenialNSEC:
		return "the zone is signed with plain NSEC, which -nsec-walk lists"
	case denial == dns.DenialNone:
		return "the zone is not signed with DNSSEC, so it has no NSEC3 chain"
	case denial == "":
		return "no name server answered the DNSSEC probe"
	case params == nil:
		return "the probe's NSEC3 record could not be read"
	case params.Algorithm != 1:
		return fmt.Sprintf("the zone hashes with algorithm %d, not SHA-1", params.Algorithm)
	case params.Iterations > dns.MaxNSEC3Iterations:
		return fmt.Sprintf("the zone asks for %d extra hash iterations, more than %d", params.Iterations, dns.MaxNSEC3Iterations)
	}
	return ""
}

// collectReport records the NSEC3 collection's outcome in r and reports it:
// what it gathered, or why it did not run (#477).
func (r *Result) collectReport(o Options, collected bool, c dns.NSEC3Chain, host, target string) {
	if !collected {
		logf(o.Info, "-nsec3-collect: not collecting %s: %s", target, r.CollectStop)
		return
	}
	r.Chain, r.CollectStop = &c, c.Stop
	r.Queries += c.Queries
	if c.Params.Iterations == 0 && len(c.Params.Salt) == 0 {
		logf(o.Info, "Zone hashes guessable: %s signs %s with NSEC3 with no extra iterations and no salt, so its hashes can be matched offline against any word list.", host, target)
	}
	if !c.Complete {
		logf(o.Info, "NSEC3 collection: %s's chain for %s stopped after %d queries (%s); matching against the %d hashes collected", host, target, c.Queries, c.Stop, len(c.Hashes))
		return
	}
	note := ""
	if c.Params.OptOut {
		note = "; the zone uses opt-out, so unsigned delegations are not among them"
	}
	logf(o.Info, "NSEC3 collection: the chain of %s holds %d hashed names, collected from %s in %d queries%s", target, len(c.Hashes), host, c.Queries, note)
}

// walkReport records the NSEC walk's outcome in r and reports it: what it
// listed, or why it did not run (#437).
func (r *Result) walkReport(o Options, walked bool, w dns.WalkResult, host, target string) {
	if !walked {
		switch r.Denial {
		case dns.DenialNSEC3:
			r.WalkStop = "the zone is signed with NSEC3, which hides its names"
		case dns.DenialNone:
			r.WalkStop = "the zone is not signed with DNSSEC, so it has no NSEC chain"
		default:
			r.WalkStop = "no name server answered the DNSSEC probe"
		}
		if r.NSEC3 != nil {
			logf(o.Info, "-nsec-walk: not walking %s: %s (NSEC3 parameters: %s)", target, r.WalkStop, r.NSEC3)
			return
		}
		logf(o.Info, "-nsec-walk: not walking %s: %s", target, r.WalkStop)
		return
	}
	r.Walked, r.WalkStop, r.WalkResume = w.Names, w.Stop, w.Resume
	r.Queries += w.Queries
	if w.Stop != "" {
		logf(o.Info, "NSEC walk: %s's chain for %s stopped after %d queries (%s); using the %d names listed", host, target, w.Queries, w.Stop, len(w.Names))
		return
	}
	logf(o.Info, "NSEC walk: listed %d names of %s from %s's NSEC chain in %d queries", len(w.Names), target, host, w.Queries)
}

// attempt is one name server's zone transfer, run beside the others.
type attempt struct {
	host  string
	addrs []string

	tried   int // addresses asked
	allowed bool
	got     []string // the zone, when an address allowed the transfer
	logs    []logLine
}

// logLine is a message held until every transfer is done, so they print in
// server order.
type logLine struct {
	f   func(string, ...any)
	msg string
}

func (a *attempt) logf(f func(string, ...any), format string, args ...any) {
	if f != nil {
		a.logs = append(a.logs, logLine{f, fmt.Sprintf(format, args...)})
	}
}

// transfer asks a's addresses in turn until one allows the transfer.
func (a *attempt) transfer(ctx context.Context, o Options, target string, timeout time.Duration) {
	for _, addr := range a.addrs {
		if ctx.Err() != nil {
			return
		}
		a.tried++
		got, err := dns.Transfer(ctx, o.endpoint(addr), target, timeout)
		if errors.Is(err, dns.ErrTransferTruncated) {
			a.allowed, a.got = true, got
			a.logf(o.Info, "Zone transfer: %s (%s) allowed AXFR of %s, but it was stopped: %v. Anyone can list this zone; restrict transfers to your secondaries.", a.host, addr, target, err)
			return
		}
		if err != nil {
			if errors.Is(err, dns.ErrTransferRefused) {
				a.logf(o.Debug, "-axfr: %s (%s): %v", a.host, addr, err)
			} else {
				a.logf(o.Info, "-axfr: %s (%s): %v", a.host, addr, err)
			}
			continue
		}
		a.allowed, a.got = true, got
		a.logf(o.Info, "Zone transfer: %s (%s) allowed AXFR of %s: %d names. Anyone can list this zone; restrict transfers to your secondaries.", a.host, addr, target, len(got))
		return // one address of a server is enough
	}
}
