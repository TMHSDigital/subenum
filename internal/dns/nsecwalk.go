package dns

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dnssecwire"
)

// MaxWalkSteps bounds an NSEC walk (#437): however long the chain, or
// however many new names a server makes up, a walk sends at most this many
// queries.
const MaxWalkSteps = 10_000

// WalkOptions configures WalkNSEC.
type WalkOptions struct {
	// Timeout bounds each query.
	Timeout time.Duration
	// MaxQueries is the most queries the walk sends (-max-queries); 0, or
	// more than MaxWalkSteps, is MaxWalkSteps.
	MaxQueries int
	// Limiter paces the queries (-rate); nil sends them unpaced.
	Limiter *RateLimiter
	// Deadline, when set, is the time after which no query starts
	// (-max-duration).
	Deadline time.Time
	// Skip reports names out of scope (-exclude): they are not returned, and
	// no query is sent for a name Skip rules out. The walk steps past an
	// excluded subtree when it can.
	Skip func(name string) bool
	// Attempts is how many times a step is sent before a network failure
	// (a timeout, a refused connection) ends the walk (-attempts, #482);
	// 0 or 1 sends each step once. Every retry takes a Limiter slot and
	// counts toward MaxQueries. A wrong or malformed answer is not retried.
	Attempts int
	// After, when set, is the name in the zone to go on from instead of the
	// apex: an earlier walk's WalkResult.Resume, so the chain before it is
	// not asked for again (#482).
	After string
}

// WalkResult is what a walk listed.
type WalkResult struct {
	// Names are the zone's names, relative to it, sorted: every owner name
	// in the chain except the apex, names that are not host names (a
	// wildcard's *) and names Skip rules out.
	Names []string
	// Queries counts the queries sent.
	Queries int64
	// Stop says why the walk ended before the chain led back to the apex;
	// "" when it listed the whole zone.
	Stop string
	// Resume is set when a network failure ended the walk (a timeout, a
	// refused connection), or its time budget or a cancellation did (#538):
	// the last name of the chain it reached, which a later walk, with a new
	// budget, can go on from as WalkOptions.After (#482). "" when the walk
	// finished, or stopped for a reason asking again would not change (its
	// limit of queries, a malformed chain).
	Resume string
}

// WalkNSEC lists zone's names by walking its NSEC chain (#437): starting at
// the apex, it asks server ("ip:port"), which should be authoritative for a
// zone signed with plain NSEC, for the name just after the last one listed
// (\000.<owner>), with the DNSSEC OK bit set, and follows the Next Domain
// Name of the NSEC record that proves the name absent, until it leads back to
// the apex. A next name that does not sort after the name asked for (a loop
// or a server that makes names up), or one outside the zone, ends the walk.
// One query per name; a truncated answer is asked again over TCP, and that
// second query takes its own Limiter slot and counts toward MaxQueries and
// Queries like any other (#512).
func WalkNSEC(ctx context.Context, server, zone string, o WalkOptions) (res WalkResult) {
	zone = lowerASCII(strings.TrimSuffix(zone, "."))
	limit := o.MaxQueries
	if limit <= 0 || limit > MaxWalkSteps {
		limit = MaxWalkSteps
	}
	names := map[string]struct{}{}
	defer func() {
		for n := range names {
			res.Names = append(res.Names, n)
		}
		sort.Strings(res.Names)
	}()
	owner := zone
	if after := lowerASCII(strings.TrimSuffix(o.After, ".")); strings.HasSuffix(after, "."+zone) {
		owner = after
	}
	for {
		switch {
		case ctx.Err() != nil:
			res.Stop, res.Resume = ctx.Err().Error(), owner
			return res
		case res.Queries >= int64(limit):
			res.Stop = fmt.Sprintf("it reached its limit of %d queries", limit)
			return res
		case !o.Deadline.IsZero() && !time.Now().Before(o.Deadline):
			res.Stop, res.Resume = "the time budget ran out", owner
			return res
		}
		qname := walkQueryName(owner, zone, o.Skip)
		if qname == "" {
			res.Stop = "the rest of the chain is out of scope"
			return res
		}
		var next string
		var err error
		// The TCP query after a truncated answer is a query like the first:
		// paced, counted, and not sent past the limit.
		overTCP := func() error {
			if res.Queries >= int64(limit) {
				return errWalkLimit
			}
			if werr := o.Limiter.Wait(ctx); werr != nil {
				return werr
			}
			res.Queries++
			return nil
		}
		for attempt := 1; ; attempt++ {
			if werr := o.Limiter.Wait(ctx); werr != nil {
				res.Stop, res.Resume = interrupted(ctx, werr, owner)
				return res
			}
			res.Queries++
			next, err = walkStep(ctx, server, qname, o.Timeout, overTCP)
			if err == nil || attempt >= max(o.Attempts, 1) || !retryable(ctx, err) ||
				res.Queries >= int64(limit) || !o.Deadline.IsZero() && !time.Now().Before(o.Deadline) {
				break
			}
		}
		if errors.Is(err, errWalkLimit) {
			res.Stop = fmt.Sprintf("it reached its limit of %d queries", limit)
			return res
		}
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, ErrPastDeadline) {
				// Cancelled mid-step, or out of time for the TCP retry
				// (#578): the step can be asked again later.
				res.Stop, res.Resume = interrupted(ctx, err, owner)
				return res
			}
			res.Stop = err.Error()
			if retryable(ctx, err) {
				res.Resume = owner
			}
			return res
		}
		if next == zone {
			return res // back at the apex: the whole chain
		}
		if !strings.HasSuffix(next, "."+zone) {
			res.Stop = fmt.Sprintf("malformed chain: the record after %s names %s, outside the zone", printable(owner), printable(next))
			return res
		}
		if canonicalCompare(next, qname) <= 0 {
			res.Stop = fmt.Sprintf("malformed chain: the record after %s names %s, which does not sort after it (a loop)", printable(owner), printable(next))
			return res
		}
		owner = next
		if o.Skip != nil && o.Skip(next) {
			continue
		}
		if rel := strings.TrimSuffix(next, "."+zone); hostLabels(rel) {
			names[rel] = struct{}{}
		}
	}
}

// interrupted is the Stop and Resume of a walk whose wait for a rate slot or
// whose step failed with err: a cancellation, or a send deadline the
// limiter reports as ErrPastDeadline (the time budget), keeps owner as the
// resume point (#578); any other error is only the stop.
func interrupted(ctx context.Context, err error, owner string) (stop, resume string) {
	switch {
	case ctx.Err() != nil:
		return ctx.Err().Error(), owner
	case errors.Is(err, ErrPastDeadline):
		return "the time budget ran out", owner
	}
	return err.Error(), ""
}

// errWalkLimit ends a step whose truncated answer would need a query past
// the walk's limit.
var errWalkLimit = errors.New("the walk reached its limit of queries")

// retryable reports whether a walk step that failed with err is worth
// sending again: a network failure or a step timeout, while the walk's own
// context is still live. An answer that was wrong or malformed is not.
func retryable(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	var ne net.Error
	return errors.As(err, &ne) || errors.Is(err, context.DeadlineExceeded)
}

// maxNameLen is the longest name in presentation form, without the final
// dot: 255 octets on the wire (RFC 1035 section 3.1).
const maxNameLen = 253

// walkQueryName is the name to ask for after owner: \000.<owner>, the first
// name that sorts after it. When that name is too long, or skip rules it out
// (owner's subtree is out of scope), the walk steps past the subtree of
// owner, or of its closest ancestor below the apex, whose next sibling skip
// allows (see afterSubtree). "" means no such name.
func walkQueryName(owner, zone string, skip func(string) bool) string {
	if q := "\x00." + owner; len(q) <= maxNameLen && (skip == nil || !skip(q)) {
		return q
	}
	for a := owner; a != zone && strings.HasSuffix(a, "."+zone); {
		label, parent, _ := strings.Cut(a, ".")
		if q := afterSubtree(label, parent); q != "" && (skip == nil || !skip(q)) {
			return q
		}
		a = parent
	}
	return ""
}

// afterSubtree is the first name in canonical order (RFC 4034 section
// 6.1) after every name at or below <label>.<parent>: <label>\000.<parent>
// when that fits, else label with its last octet raised to the next one in
// canonical order, carrying over \377 octets, which leaves no name between
// (#560). "" when label is all \377 octets.
func afterSubtree(label, parent string) string {
	if len(label) < 63 && len(label)+1+1+len(parent) <= maxNameLen {
		return label + "\x00." + parent
	}
	b := []byte(label)
	for len(b) > 0 {
		c := b[len(b)-1]
		if c == 0xff {
			b = b[:len(b)-1]
			continue
		}
		c++
		switch {
		case c == '.':
			c++ // a dot cannot be written inside a label here
		case c >= 'A' && c <= 'Z':
			c = 'Z' + 1 // upper case sorts as lower case
		}
		b[len(b)-1] = c
		return string(b) + "." + parent
	}
	return ""
}

// walkStep asks server about qname and returns the Next Domain Name of the
// NSEC record that covers it. overTCP is called before the second query a
// truncated answer needs; its error ends the step without sending it.
func walkStep(ctx context.Context, server, qname string, timeout time.Duration, overTCP func() error) (string, error) {
	id := uint16(rand.UintN(1 << 16)) //nolint:gosec // a DNS message ID, not a secret
	query, err := denialQuery(id, qname+".")
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// The walk paces and counts its UDP query itself, as one step; only
	// the TCP retry of a truncated answer goes through overTCP.
	resp, _, err := askAuthoritative(ctx, server, query, 0, func(network string) error {
		if network == "tcp" {
			return overTCP()
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return readCoveringNSEC(resp, id, qname)
}

// readCoveringNSEC returns the next name of the NSEC record in msg's
// authority section that covers qname: the one whose owner is the last to
// sort at or before it.
func readCoveringNSEC(msg []byte, id uint16, qname string) (string, error) {
	p, h, err := startReply(msg, id, "")
	if err != nil {
		return "", err
	}
	if h.RCode != dnsmessage.RCodeSuccess && h.RCode != dnsmessage.RCodeNameError {
		return "", fmt.Errorf("the server answered %s", h.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return "", err
	}
	if err := p.SkipAllAnswers(); err != nil {
		return "", err
	}
	best, bestNext := "", ""
	for {
		rh, err := p.AuthorityHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			if best == "" {
				return "", fmt.Errorf("no NSEC record covers %s", printable(qname))
			}
			return bestNext, nil
		}
		if err != nil {
			return "", err
		}
		if rh.Type != typeNSEC {
			if err := p.SkipAuthority(); err != nil {
				return "", err
			}
			continue
		}
		rr, err := p.UnknownResource()
		if err != nil {
			return "", err
		}
		owner := lowerASCII(strings.TrimSuffix(rh.Name.String(), "."))
		next, err := nsecNext(rr.Data)
		if err != nil {
			return "", err
		}
		// The record that covers qname is the one owned by the closest name
		// at or before it; an answer may also carry others, such as the one
		// proving no wildcard applies. The caller checks its next name.
		if canonicalCompare(owner, qname) <= 0 && (best == "" || canonicalCompare(owner, best) > 0) {
			best, bestNext = owner, next
		}
	}
}

// nsecNext reads the Next Domain Name at the start of NSEC record data:
// uncompressed wire format, lowercased, without the trailing dot.
func nsecNext(data []byte) (string, error) {
	name, err := dnssecwire.ReadName(data)
	switch {
	case errors.Is(err, dnssecwire.ErrNoRoot):
		return "", errors.New("malformed NSEC record")
	case errors.Is(err, dnssecwire.ErrDotInLabel):
		return "", errors.New("NSEC next name has a label with a dot in it")
	case err != nil:
		return "", errors.New("malformed NSEC next name")
	}
	return name, nil
}

// canonicalCompare orders names as RFC 4034 section 6.1 does, the order the
// lab server signs its chain in (#521).
var canonicalCompare = dnssecwire.CanonicalCompare

// lowerASCII lowercases ASCII letters only, as DNS names compare, leaving
// other octets alone.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// hostLabels reports whether rel is made of host-name labels: letters,
// digits, hyphens and underscores.
func hostLabels(rel string) bool {
	if rel == "" {
		return false
	}
	for label := range strings.SplitSeq(rel, ".") {
		if label == "" {
			return false
		}
		for _, c := range []byte(label) {
			ok := 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_'
			if !ok {
				return false
			}
		}
	}
	return true
}

// printable shows a name in messages with octets outside printable ASCII
// escaped as \DDD.
func printable(name string) string {
	var b strings.Builder
	for _, c := range []byte(name) {
		if c < '!' || c > '~' {
			fmt.Fprintf(&b, `\%03d`, c)
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}
