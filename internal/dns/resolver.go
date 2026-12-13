// Package dns resolves candidate names, classifies lookup outcomes, detects
// wildcard zones, paces queries and simulates resolution for -simulate.
package dns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
)

// Record is a single resolved DNS record. Type is "A", "AAAA", "CNAME", etc.
// Value is the IP address (A/AAAA), the target name (CNAME), the name server
// (NS), "<preference> <host>" (MX), the text (TXT),
// "<priority> <weight> <port> <target>" (SRV) or
// "<priority> <target> [alpn=<ids>] [port=<n>]" (HTTPS).
type Record struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// RecordKey identifies a record by type and value, for de-duplication and
// fingerprint matching.
func RecordKey(r Record) string { return r.Type + "\x00" + r.Value }

// DefaultTypes is the record-type set used when none is specified; it preserves
// the historical LookupHost behavior (A and AAAA).
var DefaultTypes = []string{"A", "AAAA"}

// typeOrder is every record type -type accepts, in the order help and
// completion list them. It is the one list (#264): Types serves it to the
// CLI's completion and the MCP schema, and queriesPerType must price each.
var typeOrder = []string{"A", "AAAA", "CNAME", "NS", "MX", "TXT", "SRV", "HTTPS"}

// Types returns the record types -type accepts, in a fixed order.
func Types() []string { return slices.Clone(typeOrder) }

// SupportedTypes names the record types -type accepts, for messages.
var SupportedTypes = strings.Join(typeOrder, ", ")

// Outcome is a coarse classification of one resolver attempt so callers can
// tell a definitive negative (NXDOMAIN) apart from an infrastructure failure.
type Outcome int

// Lookup outcomes, from a definitive answer to an interrupted lookup.
const (
	// OutcomeFound means the lookup returned records of a requested type.
	OutcomeFound Outcome = iota
	// OutcomeNXDomain is a definitive negative: the name does not exist, or it
	// exists but has no records of the requested types (NODATA). Go's resolver
	// already reports NODATA as not-found for A/AAAA; CNAME is folded in here too.
	OutcomeNXDomain
	OutcomeTimeout
	OutcomeRefused
	OutcomeOther
	// OutcomeCanceled means the scan context was cancelled mid-lookup. It says
	// nothing about the resolver and must not be counted as a failure.
	OutcomeCanceled
)

// String names an outcome for messages.
func (o Outcome) String() string {
	switch o {
	case OutcomeFound:
		return "found"
	case OutcomeNXDomain:
		return "NXDOMAIN"
	case OutcomeTimeout:
		return "timeout"
	case OutcomeRefused:
		return "refused"
	case OutcomeCanceled:
		return "canceled"
	}
	return "error"
}

// Classify maps a resolver error onto a coarse outcome so callers can tell a
// definitive negative (NXDOMAIN) apart from an infrastructure failure.
func Classify(err error) Outcome {
	if err == nil {
		return OutcomeFound
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, ErrPastDeadline) {
		return OutcomeCanceled
	}
	var de *net.DNSError
	if errors.As(err, &de) {
		switch {
		case de.IsNotFound:
			return OutcomeNXDomain
		case de.IsTimeout:
			return OutcomeTimeout
		}
		// Go's resolver reports RCODE REFUSED as "server misbehaving" and
		// copies a transport error's text, so the only REFUSED wording that
		// reaches here is this package's own: fixErr's for the RCODE and the
		// DoH 429/503 one. A bare "refused" would also match a socket's
		// "connection refused" from a closed port or a resolver that is down,
		// which is not the rate-limit signal (#377).
		if strings.Contains(de.Err, refusedPhrase) {
			return OutcomeRefused
		}
	}
	return OutcomeOther
}

// refusedPhrase is the wording every error this package raises for a refused
// query carries, and the only text Classify counts as REFUSED.
const refusedPhrase = "refused the query"

// ParseTypes parses a comma-separated record-type list (for example
// "A,AAAA,CNAME") into a normalized, de-duplicated, uppercase slice.
func ParseTypes(s string) ([]string, error) {
	if strings.TrimSpace(s) == "" {
		return append([]string(nil), DefaultTypes...), nil
	}
	seen := map[string]bool{}
	var out []string
	for _, part := range strings.Split(s, ",") {
		t := strings.ToUpper(strings.TrimSpace(part))
		if t == "" {
			continue
		}
		if !slices.Contains(typeOrder, t) {
			return nil, fmt.Errorf("unsupported record type %q (want %s)", part, SupportedTypes)
		}
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return append([]string(nil), DefaultTypes...), nil
	}
	return out, nil
}

// NewResolver returns a PreferGo resolver that always dials dnsServer. The Dial
// hook honors the network argument so a truncated UDP response can fall back to TCP.
//
// Go's resolver dials a fresh connection for every query it sends, including
// its own internal retries (attempts x system nameservers on SERVFAIL, REFUSED
// or socket errors), so each dial is one wire query. Once the server has
// answered a lookup with a failure, those retries are refused here and never
// sent: they would all go to the one -dns-server (#505). With a -dns-server
// list, the first of them goes to another member instead (#566). Under a lookup
// started by ResolveTypes, any other dial beyond the slots reserved up front
// (the TCP retry after a truncated answer, a retry after a socket error) takes
// another rate slot, which keeps the average -rate however many queries Go
// decides to send (#50). That dial is not held back for its slot: the
// reservations after it are (#502).
func NewResolver(timeout time.Duration, dnsServer string) *net.Resolver {
	return newResolver(timeout, dnsServer, nil)
}

// newResolver is NewResolver with its idle UDP sockets counted against
// budget, which a pool shares across its members (#252); nil is a budget of
// the resolver's own.
func newResolver(timeout time.Duration, dnsServer string, budget *idleBudget) *net.Resolver {
	dl := newDialer(timeout, dnsServer, budget) // UDP/TCP, DoT or DoH (#86)
	shown := DisplayServer(dnsServer)           // what errors name; no DoH credential (#410)
	md, _ := dl.(*multiDialer)                  // a -dns-server list (#531)
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			// Go runs A and AAAA lookups in a goroutine of its own, which
			// keeps retrying after the caller's timeout under a context that
			// is canceled and has lost the caller's values. A pooled
			// connection would let such a retry onto the wire unpaced and
			// uncounted, so a dial under a finished context is refused (#295).
			if err := dialCtx.Err(); err != nil {
				return nil, err
			}
			b, _ := dialCtx.Value(budgetKey{}).(*wireBudget)
			member := -1 // the -dns-server list member to dial; -1 is its next in turn
			if b != nil && b.failed.Load() && b.dials.Load() >= b.prepaid {
				// The server has answered with a failure. Go would ask
				// again, once per attempt and system nameserver, and every
				// one of those would go to this same server, which with
				// REFUSED is already shedding load (#505). Nothing is sent
				// or counted; -attempts decides whether the name is retried.
				// A -dns-server list is the exception: one retry goes to
				// another member that is not benched, charged like any
				// other dial past the reserved slots (#566).
				ok := false
				if md != nil && b.failover.CompareAndSwap(false, true) {
					member, ok = md.pickOther(int(b.member.Load()) - 1)
				}
				if !ok {
					return nil, errAnswered
				}
				// What follows is the new member's: its answer, and a TCP
				// retry should it come back truncated.
				b.refused.Store(false)
				b.failed.Store(false)
			}
			if c, ok := dialCtx.Value(queryCounterKey{}).(*atomic.Int64); ok {
				c.Add(1)
			}
			if b != nil {
				if md != nil {
					// Errors name the member dialed, not the list (#567).
					if member < 0 {
						member = md.pick()
					}
					b.member.Store(int32(member + 1))
					b.server.Store(md.shown[member])
				} else {
					b.server.Store(shown)
				}
				if b.dials.Add(1) > b.prepaid {
					// Charged, not waited for: the lookup's timeout is
					// already running (#502).
					if err := limiterFrom(dialCtx).Charge(dialCtx); err != nil {
						return nil, err
					}
				}
			}
			var c net.Conn
			var err error
			if md != nil && b != nil {
				c, err = md.dialMember(dialCtx, network, member)
			} else {
				c, err = dl.dial(dialCtx, network)
			}
			if err != nil || b == nil {
				return c, err
			}
			// Go frames UDP and TCP differently depending on whether the conn
			// is a net.PacketConn, so a UDP wrapper must stay one.
			if u, ok := c.(*pooledUDPConn); ok {
				return &rcodeUDPConn{pooledUDPConn: u, b: b}, nil
			}
			return &rcodeTCPConn{Conn: c, b: b}, nil
		},
	}
	registerDialer(r, dl)
	return r
}

// errAnswered ends Go's own retries of a query the server answered with a
// failure (#505). It reads as Go's error for such an answer, so the lookup's
// error is what it was when those retries were sent.
var errAnswered = errors.New("server misbehaving")

// wireBudget follows one per-type lookup through Go's resolver: the rate
// slots ResolveTypes reserved for it, the queries actually dialed, whether
// any response carried RCODE REFUSED, and whether any carried a failure
// (SERVFAIL, REFUSED or another RCODE Go's resolver asks again after).
type wireBudget struct {
	prepaid int32
	dials   atomic.Int32
	refused atomic.Bool
	failed  atomic.Bool
	server  atomic.Value // string: the -dns-server actually dialed
	// For a -dns-server list: the member last dialed, plus one (0 is none),
	// and whether the one retry on another member was taken (#566).
	member   atomic.Int32
	failover atomic.Bool
}

type budgetKey struct{}

type queryCounterKey struct{}

// WithQueryCounter attaches c to ctx; every DNS query a resolver from
// NewResolver dials under that ctx (retries included) increments it, so a
// scan can report the queries it actually sent (#70).
func WithQueryCounter(ctx context.Context, c *atomic.Int64) context.Context {
	return context.WithValue(ctx, queryCounterKey{}, c)
}

// fixErr rewrites what Go's resolver cannot report: it names the system
// nameserver instead of the one dialed, and reports REFUSED as a generic
// "server misbehaving", hiding the most common rate-limit signal (#50).
func (b *wireBudget) fixErr(err error) error {
	var de *net.DNSError
	if !errors.As(err, &de) {
		return err
	}
	cp := *de
	if s, ok := b.server.Load().(string); ok {
		cp.Server = s
	}
	if b.refused.Load() && Classify(err) == OutcomeOther {
		cp.Err = "server " + refusedPhrase + " (REFUSED)"
	}
	return &cp
}

// noteRCode inspects a DNS message header: QR set and RCODE 5 is REFUSED,
// and any RCODE but NOERROR (0) and NXDOMAIN (3) is a failure.
func (b *wireBudget) noteRCode(msg []byte) {
	if len(msg) < 4 || msg[2]&0x80 == 0 {
		return
	}
	switch msg[3] & 0x0F {
	case 0, 3:
	case 5:
		b.refused.Store(true)
		b.failed.Store(true)
	default:
		b.failed.Store(true)
	}
}

// rcodeUDPConn records a REFUSED response as Go's resolver reads it. Each
// Read returns one whole datagram. The socket is reused between queries
// (#180), so a late answer to an earlier query can arrive first; only a
// reply carrying the ID of a query sent on this conn counts.
type rcodeUDPConn struct {
	*pooledUDPConn
	b   *wireBudget
	ids []uint16 // IDs of the queries written to this conn
}

func (c *rcodeUDPConn) Write(p []byte) (int, error) {
	if len(p) >= 2 {
		c.ids = append(c.ids, binary.BigEndian.Uint16(p))
	}
	return c.pooledUDPConn.Write(p)
}

func (c *rcodeUDPConn) Read(p []byte) (int, error) {
	n, err := c.pooledUDPConn.Read(p)
	if n >= 2 && slices.Contains(c.ids, binary.BigEndian.Uint16(p)) {
		c.b.noteRCode(p[:n])
	}
	return n, err
}

// rcodeTCPConn is rcodeUDPConn for TCP, where the message follows a two-byte
// length prefix and may arrive split across reads.
type rcodeTCPConn struct {
	net.Conn
	b   *wireBudget
	hdr []byte // the first bytes of the stream, until the RCODE is known
}

func (c *rcodeTCPConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if len(c.hdr) < 6 {
		c.hdr = append(c.hdr, p[:min(n, 6-len(c.hdr))]...)
		if len(c.hdr) == 6 {
			c.b.noteRCode(c.hdr[2:])
		}
	}
	return n, err
}

// fqdn makes domain absolute. Without the trailing dot Go's resolver may also
// try every resolv.conf search suffix (and try them first when the name has
// fewer dots than ndots, as in Kubernetes pods), multiplying queries for each
// missing name.
func fqdn(domain string) string {
	if strings.HasSuffix(domain, ".") {
		return domain
	}
	return domain + "."
}

// queriesPerType is how many DNS queries one lookup of each type puts on the
// wire when the first answer is definitive. CNAME is one query of its own
// (lookupCNAME), not Go's LookupCNAME, which also sends A and AAAA (#249);
// HTTPS is one query of its own too (lookupHTTPS, #438). Following an alias
// chain costs CNAME one more query per hop when neither A nor AAAA is asked
// (#573).
// These slots are reserved before the lookup's timeout starts; anything sent
// beyond them (Go's retries, a TCP retry after truncation) is charged as it
// is dialed (see NewResolver).
var queriesPerType = map[string]int32{"A": 1, "AAAA": 1, "CNAME": 1, "NS": 1, "MX": 1, "TXT": 1, "SRV": 1, "HTTPS": 1}

// QueriesFor is how many queries one lookup of types puts on the wire, by
// queriesPerType; empty types means DefaultTypes, as in ResolveTypes. The
// pool's per-resolver cap reserves this many slots, so it matches what the
// global -rate limiter charges (#236).
func QueriesFor(types []string) int {
	if len(types) == 0 {
		types = DefaultTypes
	}
	n := 0
	for _, t := range types {
		n += int(queriesPerType[t])
	}
	return n
}

// Lookup is how one name is looked up: the resolver, the per-type timeout,
// how many attempts a retried lookup makes, the record types, and the verbose
// logger. Naming the fields keeps a swapped attempts/types argument from
// compiling (#163). The zero value of each field has a meaning: Attempts < 1
// is one attempt, empty Types is DefaultTypes, and a nil Logf discards lines.
type Lookup struct {
	Resolver *net.Resolver
	Timeout  time.Duration
	Attempts int
	Types    []string
	Logf     Logf
}

// ResolveTypes performs one per-type DNS lookup of domain for each of
// l.Types and returns the matching records, the time spent in lookups, and
// the most severe lookup error (if any). It neither retries nor logs. The
// caller should reuse a single *net.Resolver across lookups (see scan.Run).
//
// Each type gets its own timeout, so a slow A answer cannot starve AAAA or
// CNAME. If ctx carries a RateLimiter (see WithLimiter), each type first waits
// for one slot per query it will send; the timeout starts only after that.
//
// The types are looked up at the same time (#250), so a name costs its
// slowest type's round trip rather than the sum of them all; the records
// and the error are combined in the order of types, as before. The
// duration is the wall time of the whole call.
func (l Lookup) ResolveTypes(ctx context.Context, domain string) ([]Record, time.Duration, error) {
	types := l.Types
	if len(types) == 0 {
		types = DefaultTypes
	}
	start := time.Now()
	type answer struct {
		recs []Record
		err  error
	}
	// Every type's rate slots are reserved together, so a send deadline lets
	// all of the name's queries go or none (#460). Each type then waits for
	// its own last slot.
	sendAt := make([]time.Time, len(types))
	if lim := limiterFrom(ctx); lim != nil {
		// The same count the pool's cap uses (#236).
		first, step, err := lim.reserveN(ctx, QueriesFor(types))
		if err != nil {
			return nil, time.Since(start), err
		}
		k := 0
		for i, t := range types {
			k += int(queriesPerType[t])
			sendAt[i] = first.Add(step * time.Duration(k-1))
		}
	}
	// With A or AAAA asked too, their answers hold the whole alias chain,
	// so the CNAME reported is its end at no extra query (#573).
	var chain *chainEnd
	if slices.Contains(types, "CNAME") && (slices.Contains(types, "A") || slices.Contains(types, "AAAA")) {
		chain = &chainEnd{}
		ctx = context.WithValue(ctx, chainKey{}, chain)
	}
	answers := make([]answer, len(types))
	if len(types) == 1 {
		answers[0].recs, answers[0].err = l.lookupOne(ctx, domain, types[0], sendAt[0])
	} else {
		var wg sync.WaitGroup
		for i, t := range types {
			wg.Go(func() {
				answers[i].recs, answers[i].err = l.lookupOne(ctx, domain, t, sendAt[i])
			})
		}
		wg.Wait()
	}
	var records []Record
	var worstErr error
	for _, a := range answers {
		if a.err != nil {
			worstErr = worse(worstErr, a.err)
			continue
		}
		records = append(records, a.recs...)
	}
	if end := chain.get(); end != "" {
		for i, r := range records {
			if r.Type == "CNAME" {
				records[i].Value = strings.TrimSuffix(end, ".")
			}
		}
	}
	return records, time.Since(start), worstErr
}

// lookupOne is one type's lookup for ResolveTypes: a wait until sendAt, the
// last of its reserved rate-limiter slots (zero when there is no limiter),
// then the lookup under its own timeout and wire budget.
func (l Lookup) lookupOne(ctx context.Context, domain, t string, sendAt time.Time) ([]Record, error) {
	if err := sleepUntil(ctx, sendAt); err != nil {
		return nil, err
	}
	b := &wireBudget{prepaid: queriesPerType[t]}
	lookupCtx, cancel := context.WithTimeout(context.WithValue(ctx, budgetKey{}, b), l.Timeout)
	defer cancel()
	recs, err := lookupType(lookupCtx, l.Resolver, fqdn(domain), domain, t)
	if err != nil {
		return nil, b.fixErr(err)
	}
	return recs, nil
}

// LookupNS is resolver.LookupNS under a wire budget, so a failure names the
// server that was dialed rather than the system resolver Go's own
// configuration holds, which saw no query (#615). It sends one query, and a
// TCP retry of a truncated answer; ctx's limiter is not waited on.
func LookupNS(ctx context.Context, resolver *net.Resolver, name string) ([]*net.NS, error) {
	b := &wireBudget{prepaid: queriesPerType["NS"]}
	ns, err := resolver.LookupNS(context.WithValue(ctx, budgetKey{}, b), name)
	if err != nil {
		return ns, b.fixErr(err)
	}
	return ns, nil
}

// probeExists is nameExists under one rate slot, l.Timeout and a wire
// budget, as lookupOne runs a type's lookup.
func (l Lookup) probeExists(ctx context.Context, domain string) error {
	if err := limiterFrom(ctx).Wait(ctx); err != nil {
		return err
	}
	b := &wireBudget{prepaid: 1}
	probeCtx, cancel := context.WithTimeout(context.WithValue(ctx, budgetKey{}, b), l.Timeout)
	defer cancel()
	if err := nameExists(probeCtx, l.Resolver, fqdn(domain)); err != nil {
		return b.fixErr(err)
	}
	return nil
}

// worse keeps the more severe of two lookup errors. Any infrastructure failure
// (timeout, refused, SERVFAIL, cancellation) outranks a not-found answer: a name
// is a definitive negative only if every requested type said so. Otherwise an
// A SERVFAIL followed by an AAAA NXDOMAIN would read as NXDOMAIN and never be
// retried (#31).
func worse(cur, next error) error {
	if cur == nil {
		return next
	}
	if Classify(cur) == OutcomeNXDomain && Classify(next) != OutcomeNXDomain {
		return next
	}
	return cur
}

// partlyValid reports whether err is Go's resolver saying that it left out
// records with invalid names from an answer that also held n valid ones.
// Those are kept: the zone being scanned chooses its record values, and one
// bad host among them must not hide the rest (its name servers, say, from
// the dangling-delegation check) or count as a failed lookup (#536).
func partlyValid(err error, n int) bool {
	var de *net.DNSError
	return n > 0 && errors.As(err, &de) && de.Err == "DNS response contained records which contain invalid names"
}

func lookupType(ctx context.Context, resolver *net.Resolver, name, domain, t string) ([]Record, error) {
	switch t {
	case "A", "AAAA":
		return lookupAddrs(ctx, resolver, name, t)
	case "CNAME":
		cname, err := lookupCNAME(ctx, resolver, name)
		if err != nil {
			return nil, err
		}
		// Under ResolveTypes with A or AAAA asked too, their answers give
		// the chain's end; otherwise it is followed here (#573).
		if _, ok := ctx.Value(chainKey{}).(*chainEnd); !ok && resolver != nil && resolver.Dial != nil {
			cname = followCNAME(ctx, resolver, name, cname)
		}
		// lookupCNAME returns the domain itself when there is no CNAME chain.
		if cname != "" && !strings.EqualFold(strings.TrimSuffix(cname, "."), strings.TrimSuffix(domain, ".")) {
			return []Record{{Type: "CNAME", Value: strings.TrimSuffix(cname, ".")}}, nil
		}
	case "NS":
		// NS records exist only where a zone is delegated (#194).
		nss, err := resolver.LookupNS(ctx, name)
		if err != nil && !partlyValid(err, len(nss)) {
			return nil, err
		}
		recs := make([]Record, 0, len(nss))
		for _, ns := range nss {
			recs = append(recs, Record{Type: "NS", Value: strings.ToLower(strings.TrimSuffix(ns.Host, "."))})
		}
		return recs, nil
	case "MX":
		mxs, err := resolver.LookupMX(ctx, name)
		if err != nil && !partlyValid(err, len(mxs)) {
			return nil, err
		}
		recs := make([]Record, 0, len(mxs))
		for _, mx := range mxs {
			recs = append(recs, Record{Type: "MX", Value: fmt.Sprintf("%d %s", mx.Pref, strings.ToLower(strings.TrimSuffix(mx.Host, ".")))})
		}
		return recs, nil
	case "TXT":
		txts, err := resolver.LookupTXT(ctx, name)
		if err != nil {
			return nil, err
		}
		recs := make([]Record, 0, len(txts))
		for _, txt := range txts {
			recs = append(recs, Record{Type: "TXT", Value: EscapeTXT(txt)})
		}
		return recs, nil
	case "SRV":
		// SRV records sit at service names such as _sip._tcp.example.com,
		// which an empty service and protocol look up as given (#419).
		_, srvs, err := resolver.LookupSRV(ctx, "", "", name)
		if err != nil && !partlyValid(err, len(srvs)) {
			return nil, err
		}
		recs := make([]Record, 0, len(srvs))
		for _, s := range srvs {
			recs = append(recs, Record{Type: "SRV", Value: fmt.Sprintf("%d %d %d %s", s.Priority, s.Weight, s.Port, strings.ToLower(strings.TrimSuffix(s.Target, ".")))})
		}
		// Go shuffles records of equal priority by weight; sorted, the same
		// answer always reads the same, so -diff-records sees no change.
		slices.SortFunc(recs, func(a, b Record) int { return strings.Compare(a.Value, b.Value) })
		return recs, nil
	case "HTTPS":
		return lookupHTTPS(ctx, resolver, name)
	}
	return nil, nil
}

// EscapeTXT makes a TXT string safe to print: a backslash, an invalid
// UTF-8 byte and every byte of a non-printable character (controls,
// line breaks, format characters such as bidi overrides) become a
// zone-file style \DDD escape. Whoever runs the scanned zone writes its
// TXT records, so the raw text must not reach a terminal or a result
// line unescaped.
func EscapeTXT(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == '\\' || (r == utf8.RuneError && size <= 1) || !unicode.IsPrint(r) {
			for _, c := range []byte(s[i : i+size]) {
				fmt.Fprintf(&b, "\\%03d", c)
			}
		} else {
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// Logf receives verbose per-lookup lines. The dns package never writes to
// stderr itself, so the caller can serialize these lines with its own output
// (for example the CLI progress line). A nil Logf discards them.
type Logf func(format string, args ...any)

// StderrLogf writes verbose lines straight to stderr, unsynchronized. It is
// the fallback for callers that set scan.Config.Verbose without a Logf.
func StderrLogf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
}

// resolveWithLog wraps ResolveTypes with the verbose per-lookup logging used
// by the CLI, returning the resolved records for the requested types.
func (l Lookup) resolveWithLog(ctx context.Context, domain string) ([]Record, time.Duration, error) {
	records, elapsed, err := l.ResolveTypes(ctx, domain)
	if l.Logf != nil {
		switch o := Classify(err); {
		case len(records) > 0 && o != OutcomeFound && o != OutcomeNXDomain:
			// Some types answered and another failed: the answer is
			// partial, and the failure is the reason it is retried (#605).
			l.Logf("Partial: %s (%s: %s; a type failed: %v) in %s", domain, records[0].Type, records[0].Value, err, elapsed)
		case len(records) > 0:
			l.Logf("Resolved: %s (%s: %s) in %s", domain, records[0].Type, records[0].Value, elapsed)
		case err == nil:
			types := l.Types
			if len(types) == 0 {
				types = DefaultTypes
			}
			l.Logf("No records: %s (%s) in %s", domain, strings.Join(types, ","), elapsed)
		default:
			l.Logf("Failed to resolve: %s (Error: %v) in %s", domain, err, elapsed)
		}
	}
	return records, elapsed, err
}

// Resolve looks domain up to l.Attempts times (at least once), logging each
// try through l.Logf and respecting ctx cancellation between attempts with a
// linear backoff delay. It returns the resolved records and a classified
// outcome for the last attempt. It is ResolvePartial without the partial flag.
func (l Lookup) Resolve(ctx context.Context, domain string) ([]Record, Outcome) {
	records, outcome, _ := l.ResolvePartial(ctx, domain)
	return records, outcome
}

// ResolvePartial is Resolve that also reports a partial answer (#357): some
// requested types answered while another timed out, was refused or failed.
// Such an answer is tried again like a failed one, and a complete answer on
// a later attempt replaces it. When every attempt stays partial, the records
// of the last partial answer are returned as OutcomeFound with partial set,
// so the caller can tell that records of a type may be missing. A later
// attempt that says the name does not exist does not erase records an
// earlier one saw: they are returned as that partial answer (#536).
func (l Lookup) ResolvePartial(ctx context.Context, domain string) (records []Record, outcome Outcome, partial bool) {
	maxAttempts := max(l.Attempts, 1)
	last := OutcomeOther
	var kept []Record // the last partial answer, returned if nothing better comes
	settle := func(o Outcome) ([]Record, Outcome, bool) {
		if kept != nil {
			return kept, OutcomeFound, true
		}
		return nil, o, false
	}
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return settle(OutcomeCanceled)
		}
		got, _, err := l.resolveWithLog(ctx, domain)
		last = Classify(err)
		if len(got) > 0 {
			// Every type answered, or the ones without records said so.
			if last == OutcomeFound || last == OutcomeNXDomain {
				return got, OutcomeFound, false
			}
			kept = got
		} else if last == OutcomeFound {
			// Lookup succeeded but produced no records of the requested types
			// (for example -type CNAME on a name with only A records). That is a
			// definitive negative, not a resolver failure (#28).
			last = OutcomeNXDomain
		}
		switch last {
		case OutcomeNXDomain, OutcomeCanceled:
			return settle(last)
		}
		if attempt < maxAttempts-1 {
			select {
			case <-time.After(time.Duration(50*(attempt+1)) * time.Millisecond):
			case <-ctx.Done():
				return settle(OutcomeCanceled)
			}
		}
	}
	return settle(last)
}

// RandomLabel returns a 32-character random hex label, the kind wildcard
// probes use: a name no real zone contains.
func RandomLabel() string { return randomHex(32) }

// randomHex returns n random hex characters.
func randomHex(n int) string {
	b := make([]byte, (n+1)/2)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)[:n]
}

// ErrWildcardInconclusive is returned (wrapped) by CheckWildcard when a probe
// neither resolved nor got a definitive negative, so the zone may or may not
// be a wildcard. Callers must not treat it as "no wildcard" (#47).
var ErrWildcardInconclusive = errors.New("wildcard check inconclusive")

// CheckWildcard probes the domain with two random subdomains, looking up the
// same record types the scan will request (empty means DefaultTypes), so a
// CNAME wildcard is fingerprinted when -type includes CNAME. Each probe is
// tried up to l.Attempts times; probes are not logged (l.Logf is unused). If
// either probe resolves the domain is treated as wildcard (conservative). The
// returned record slice is the union of both probe answers and is the
// fingerprint used to filter later results.
//
// The check is conclusive only when every probe ended found or NXDOMAIN/NODATA.
// Otherwise the error wraps ErrWildcardInconclusive. Returns (isWildcard,
// fingerprint, error).
func (l Lookup) CheckWildcard(ctx context.Context, domain string) (bool, []Record, error) {
	return l.checkWildcard(ctx, domain, 2, false)
}

// Fingerprint probes sizing for FingerprintWildcard (#48).
const (
	fingerprintProbes    = 5   // initial probes
	fingerprintMaxProbes = 128 // hard cap when the answers rotate
)

// FingerprintWildcard is CheckWildcard for the scan root, where the
// fingerprint filters every result. It starts with five probes, and when
// their answers differ (a wildcard served from a rotating CDN or
// load-balancer pool) it keeps probing until the fingerprint has not grown
// for max(8, 4 x its size) consecutive probes, so the whole pool is learned
// rather than the two addresses two probes happened to see (#48).
func (l Lookup) FingerprintWildcard(ctx context.Context, domain string) (bool, []Record, error) {
	return l.checkWildcard(ctx, domain, fingerprintProbes, true)
}

func (l Lookup) checkWildcard(ctx context.Context, domain string, probes int, saturate bool) (bool, []Record, error) {
	if len(l.Types) == 0 {
		l.Types = DefaultTypes
	}
	l.Attempts = max(l.Attempts, 1)
	l.Logf = nil
	attempts := l.Attempts
	var fp []Record
	seen := map[string]struct{}{}
	add := func(recs []Record) (grew bool) {
		for _, r := range recs {
			k := RecordKey(r)
			if _, ok := seen[k]; !ok {
				seen[k] = struct{}{}
				fp = append(fp, r)
				grew = true
			}
		}
		return grew
	}
	lookup := func() ([]Record, error) {
		recs, o := l.Resolve(ctx, RandomLabel()+"."+domain)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if o != OutcomeFound && o != OutcomeNXDomain {
			return nil, fmt.Errorf("%w for %s: probe lookup failed (%s) after %d attempt(s)", ErrWildcardInconclusive, domain, o, attempts)
		}
		return recs, nil
	}
	probe := func() error {
		recs, err := lookup()
		if err == nil {
			add(recs)
		}
		return err
	}

	// The initial probes are independent, so they go out together: one
	// round trip before the scan starts instead of one per probe (#464).
	// They are combined in order, as if sent one after another.
	type answer struct {
		recs []Record
		err  error
	}
	answers := make([]answer, probes)
	var wg sync.WaitGroup
	for i := range answers {
		wg.Go(func() { answers[i].recs, answers[i].err = lookup() })
	}
	wg.Wait()
	firstSize := -1
	for _, a := range answers {
		if a.err != nil {
			return false, nil, a.err
		}
		add(a.recs)
		if firstSize < 0 {
			firstSize = len(fp)
		}
	}
	if len(fp) == 0 {
		return false, nil, nil
	}
	// The fingerprint grew after the first probe, so the answers rotate.
	if saturate && len(fp) > firstSize {
		stale := 0
		for n := probes; n < fingerprintMaxProbes && stale < max(8, 4*len(fp)); n++ {
			before := len(fp)
			if err := probe(); err != nil {
				return false, nil, err
			}
			if len(fp) > before {
				stale = 0
			} else {
				stale++
			}
		}
	}
	return true, fp, nil
}
