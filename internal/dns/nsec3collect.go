package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dnssecwire"
)

// MaxNSEC3Iterations is the most extra hash iterations a zone's NSEC3
// parameters may ask for and still be collected (#477): every candidate is
// hashed that many times over, and RFC 9276 recommends none.
const MaxNSEC3Iterations = 100

// MaxNSEC3SaltLen is the longest salt, in bytes, a zone's NSEC3 parameters
// may have and still be collected: the salt is hashed again with every
// iteration, so a long one multiplies the cost of each, and RFC 9276
// recommends none.
const MaxNSEC3SaltLen = 32

// NSEC3Refusal says why a chain hashed with p is not collected, or "" when
// it can be: only SHA-1 is defined, and the iterations and the salt length
// are bounded because every random name tried and every candidate matched
// is hashed with them.
func NSEC3Refusal(p dnssecwire.NSEC3Params) string {
	switch {
	case p.Algorithm != 1:
		return fmt.Sprintf("the zone hashes with algorithm %d, not SHA-1", p.Algorithm)
	case p.Iterations > MaxNSEC3Iterations:
		return fmt.Sprintf("the zone asks for %d extra hash iterations, more than %d", p.Iterations, MaxNSEC3Iterations)
	case len(p.Salt) > MaxNSEC3SaltLen:
		return fmt.Sprintf("the zone's salt is %d bytes long, more than %d", len(p.Salt), MaxNSEC3SaltLen)
	}
	return ""
}

// CollectOptions configures CollectNSEC3.
type CollectOptions struct {
	// Timeout bounds each query.
	Timeout time.Duration
	// MaxQueries is the most queries the collection sends; 0, or more than
	// MaxWalkSteps, is MaxWalkSteps.
	MaxQueries int
	// Limiter paces the queries (-rate); nil sends them unpaced.
	Limiter *RateLimiter
	// Deadline, when set, is the time after which no query starts.
	Deadline time.Time
	// Attempts is how many times a query is sent before a network failure
	// ends the collection; 0 or 1 sends each once.
	Attempts int
	// maxHashes, when positive, stands in for MaxNSEC3Hashes, which the
	// query limit keeps out of a test's reach.
	maxHashes int
}

// NSEC3Chain is what a collection gathered of a zone's NSEC3 chain (#477).
type NSEC3Chain struct {
	Params dnssecwire.NSEC3Params
	// Hashes are the hashed owner names the chain was seen to hold, sorted.
	// When Complete, they are every owner: one per name in the zone,
	// counting empty non-terminals (and, under opt-out, only the names
	// with secure delegations or records).
	Hashes  [][dnssecwire.HashSize]byte
	Queries int64
	// Complete is set when the records collected close the ring: every
	// hash's next is a hash collected, and following them visits all.
	Complete bool
	// Stop says why the collection ended before the ring closed; "" when
	// it closed.
	Stop string
}

// Has reports whether the chain holds h.
func (c *NSEC3Chain) Has(h [dnssecwire.HashSize]byte) bool {
	if c == nil {
		return false
	}
	_, ok := slices.BinarySearchFunc(c.Hashes, h, compareHash)
	return ok
}

func compareHash(a, b [dnssecwire.HashSize]byte) int { return bytes.Compare(a[:], b[:]) }

// ring is the part of an NSEC3 chain collected so far: each owner hash and
// the next one its record names.
type ring struct {
	next   map[[dnssecwire.HashSize]byte][dnssecwire.HashSize]byte
	owners [][dnssecwire.HashSize]byte // the keys of next, sorted
}

// add records one NSEC3 record; it reports whether the record was new.
func (r *ring) add(owner, next [dnssecwire.HashSize]byte) bool {
	if _, ok := r.next[owner]; ok {
		return false
	}
	r.next[owner] = next
	i, _ := slices.BinarySearchFunc(r.owners, owner, compareHash)
	r.owners = slices.Insert(r.owners, i, owner)
	return true
}

// covered reports whether h is an owner, or falls in the span a collected
// record proves empty: after its owner and before its next, wrapping round
// at the end of the ring.
func (r *ring) covered(h [dnssecwire.HashSize]byte) bool {
	if len(r.owners) == 0 {
		return false
	}
	i, found := slices.BinarySearchFunc(r.owners, h, compareHash)
	if found {
		return true
	}
	// The owner just before h, or the last one when h sorts before all.
	owner := r.owners[(i-1+len(r.owners))%len(r.owners)]
	next := r.next[owner]
	if compareHash(owner, next) < 0 {
		return compareHash(owner, h) < 0 && compareHash(h, next) < 0
	}
	// The record that wraps round: owner is the last hash, next the first.
	return compareHash(h, owner) > 0 || compareHash(h, next) < 0
}

// uncoveredShare is the share of the hash space covered does not cover, to
// the precision of a float64: what a random name's hash has to hit for the
// next query to prove a new span empty.
func (r *ring) uncoveredShare() float64 {
	if len(r.owners) == 0 {
		return 1
	}
	pos := func(h [dnssecwire.HashSize]byte) float64 {
		return float64(binary.BigEndian.Uint64(h[:8])) / (1 << 64)
	}
	var u float64
	last := len(r.owners) - 1
	for i, owner := range r.owners {
		next := r.next[owner]
		if i < last {
			// Between this owner and the next one: the span covers up to
			// its next hash; a span that wraps round covers all of it.
			if end := pos(r.owners[i+1]); compareHash(owner, next) < 0 {
				u += end - min(pos(next), end)
			}
			continue
		}
		// The last owner's stretch runs past the top round to the first.
		first := pos(r.owners[0])
		if compareHash(owner, next) < 0 {
			u += 1 - pos(next) + first
		} else {
			u += first - min(pos(next), first)
		}
	}
	return u
}

// closed reports whether the records collected close the ring.
func (r *ring) closed() bool {
	if len(r.owners) == 0 {
		return false
	}
	start := r.owners[0]
	h, seen := start, 0
	for {
		next, ok := r.next[h]
		if !ok {
			return false
		}
		seen++
		if next == start {
			return seen == len(r.owners)
		}
		if seen > len(r.owners) {
			return false
		}
		h = next
	}
}

// maxNSEC3PerAnswer is the most NSEC3 records one answer contributes: a
// denial of existence needs at most three (the closest encloser, the next
// closer name and the wildcard, RFC 5155 section 7.2.1), so more are not
// read.
const maxNSEC3PerAnswer = 3

// MaxNSEC3Hashes is the most hashes one collection keeps, the bound
// -axfr puts on the names of one transfer.
const MaxNSEC3Hashes = MaxTransferNames

// gapTries is one round of the search for a random name whose hash no
// collected record covers. After a round in which every name lands in a
// span already proved empty, the share of the ring left is measured: under
// minUncovered the collection ends, else another round is tried, up to
// maxGapRounds before one query.
const gapTries = 4096

// minUncovered is the share of the hash space left unproved below which a
// collection ends: the ring is all but closed (more than 99.99% of it
// proved), and finding a name in the rest would take tens of thousands of
// hashes per query. A small zone's spans can be far smaller than its
// average (lab 8's eight names leave one of about 1/1100), so the share is
// measured rather than guessed from the tries that missed.
const minUncovered = 1e-4

// maxGapRounds bounds the rounds of gapTries before one query: with at
// least minUncovered of the ring left, twenty rounds all miss it with odds
// under e^-8.
const maxGapRounds = 20

// collectBlocks bounds the SHA-1 blocks (dnssecwire.HashBlocks) one
// collection hashes in its search for names to ask about: seconds of one
// core at the most iterations and the longest salt allowed. Closing a ring
// of n names takes about n ln n tries, so this is far more than the
// MaxWalkSteps queries a collection may send need at those parameters.
const collectBlocks = 1 << 26

// searchCheckEvery is how many tries the search for a name runs between
// looks at the context and the deadline, so Ctrl-C and -max-duration end it
// within milliseconds.
const searchCheckEvery = 64

// uselessLimit ends a collection after this many answers in a row that
// added no record: a server that does not answer with NSEC3 records, or
// keeps giving the same ones, will not close the ring.
const uselessLimit = 20

// CollectNSEC3 gathers zone's NSEC3 chain from server ("ip:port"), which
// should be authoritative for it, without listing a single name (#477): it
// asks, with the DNSSEC OK bit, about random names whose hashes no record
// collected so far covers, so every answer proves a new span of the ring
// empty, until the ring closes or a bound ends it. p are the zone's hashing
// parameters, from the DNSSEC probe. Each query takes a Limiter slot and
// counts toward MaxQueries, the TCP retry of a truncated answer too.
func CollectNSEC3(ctx context.Context, server, zone string, p dnssecwire.NSEC3Params, o CollectOptions) (res NSEC3Chain) {
	zone = lowerASCII(strings.TrimSuffix(zone, "."))
	res.Params = p
	if why := NSEC3Refusal(p); why != "" {
		res.Stop = why
		return res
	}
	search := nameSearch{zone: zone, p: p, deadline: o.Deadline, blocks: collectBlocks}
	hashCap := MaxNSEC3Hashes
	if o.maxHashes > 0 {
		hashCap = o.maxHashes
	}
	limit := o.MaxQueries
	if limit <= 0 || limit > MaxWalkSteps {
		limit = MaxWalkSteps
	}
	r := ring{next: map[[dnssecwire.HashSize]byte][dnssecwire.HashSize]byte{}}
	defer func() { res.Hashes = slices.Clone(r.owners) }()
	useless := 0
	for {
		switch {
		case r.closed():
			res.Complete = true
			return res
		case ctx.Err() != nil:
			res.Stop = ctx.Err().Error()
			return res
		case res.Queries >= int64(limit):
			res.Stop = fmt.Sprintf("it reached its limit of %d queries", limit)
			return res
		case !o.Deadline.IsZero() && !time.Now().Before(o.Deadline):
			res.Stop = "the time budget ran out"
			return res
		case len(r.owners) >= hashCap:
			res.Stop = fmt.Sprintf("it holds %d hashes, the most one collection keeps", hashCap)
			return res
		case useless >= uselessLimit:
			res.Stop = fmt.Sprintf("%d answers in a row added no NSEC3 record", uselessLimit)
			return res
		}
		name, stop := search.uncovered(ctx, &r)
		if stop != "" {
			res.Stop = stop
			return res
		}
		var records []nsec3Record
		var err error
		for attempt := 1; ; attempt++ {
			if werr := o.Limiter.Wait(ctx); werr != nil {
				res.Stop = werr.Error()
				return res
			}
			res.Queries++
			records, err = nsec3Step(ctx, server, zone, name, o.Timeout, func() error {
				if res.Queries >= int64(limit) {
					return errWalkLimit
				}
				if werr := o.Limiter.Wait(ctx); werr != nil {
					return werr
				}
				res.Queries++
				return nil
			})
			if err == nil || attempt >= max(o.Attempts, 1) || !retryable(ctx, err) || res.Queries >= int64(limit) {
				break
			}
		}
		if errors.Is(err, errWalkLimit) {
			res.Stop = fmt.Sprintf("it reached its limit of %d queries", limit)
			return res
		}
		if err != nil {
			res.Stop = err.Error()
			return res
		}
		added := false
		for _, rec := range records {
			if !dnssecwire.EqualParams(rec.params, p) {
				continue
			}
			// Opt-out is set per record: one span that skips unsigned
			// delegations is enough that a name outside the chain may
			// exist (#559).
			res.Params.OptOut = res.Params.OptOut || rec.params.OptOut
			if r.add(rec.owner, rec.next) {
				added = true
			}
		}
		if added {
			useless = 0
		} else {
			useless++
		}
	}
}

// nameSearch finds the names a collection asks about, within its hashing
// budget.
type nameSearch struct {
	zone     string
	p        dnssecwire.NSEC3Params
	deadline time.Time
	// blocks is the SHA-1 blocks the collection may still hash.
	blocks int
}

// uncovered returns a random name under the zone whose hash no record in r
// covers, so asking about it proves a new span empty. stop, when set, says
// why none was found: the ring is all but closed, the tries or the hashing
// budget ran out, the context ended or the deadline passed.
func (s *nameSearch) uncovered(ctx context.Context, r *ring) (name, stop string) {
	for round := range maxGapRounds {
		if round > 0 {
			switch u := r.uncoveredShare(); {
			case u <= 0:
				return "", "the records collected prove every hash empty but do not close the ring"
			case u < minUncovered:
				return "", fmt.Sprintf("the ring is all but closed: less than %g of it is left unproved", minUncovered)
			}
		}
		if name, stop = s.round(ctx, r); name != "" || stop != "" {
			return name, stop
		}
	}
	return "", fmt.Sprintf("%d random names in a row fell in spans already proved empty", maxGapRounds*gapTries)
}

// round is one round of gapTries of uncovered; it returns "", "" when every
// name tried was covered.
func (s *nameSearch) round(ctx context.Context, r *ring) (name, stop string) {
	for try := range gapTries {
		if try%searchCheckEvery == 0 {
			if err := ctx.Err(); err != nil {
				return "", err.Error()
			}
			if !s.deadline.IsZero() && !time.Now().Before(s.deadline) {
				return "", "the time budget ran out"
			}
		}
		name = randomLabel() + "." + s.zone
		cost := dnssecwire.HashBlocks(name, s.p)
		if cost > s.blocks {
			return "", "it hashed as many random names as one collection may"
		}
		s.blocks -= cost
		if !r.covered(dnssecwire.Hash(name, s.p)) {
			return name, ""
		}
	}
	return "", ""
}

// randomLabel is a short random label: the probe names only need to hash
// somewhere new, and short ones are cheap to hash many times over.
func randomLabel() string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 12)
	for i := range b {
		b[i] = letters[rand.IntN(len(letters))] //nolint:gosec // probe names, not secrets
	}
	return string(b)
}

// nsec3Record is one NSEC3 record of an answer: its owner's hash, the next
// hash and its parameters.
type nsec3Record struct {
	owner, next [dnssecwire.HashSize]byte
	params      dnssecwire.NSEC3Params
}

// nsec3Step asks server about name with the DNSSEC OK bit set and returns
// the NSEC3 records of the answer's authority section. overTCP is called
// before the second query a truncated answer needs.
func nsec3Step(ctx context.Context, server, zone, name string, timeout time.Duration, overTCP func() error) ([]nsec3Record, error) {
	id := uint16(rand.UintN(1 << 16)) //nolint:gosec // a DNS message ID, not a secret
	query, err := denialQuery(id, name+".")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, _, err := askAuthoritative(ctx, server, query, 0, func(network string) error {
		if network == "tcp" {
			return overTCP()
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return readNSEC3Records(resp, id, zone)
}

// readNSEC3Records returns the well-formed NSEC3 records of msg's authority
// section whose owner is a hash directly under zone, the first
// maxNSEC3PerAnswer of them.
func readNSEC3Records(msg []byte, id uint16, zone string) ([]nsec3Record, error) {
	p, h, err := startReply(msg, id, "")
	if err != nil {
		return nil, err
	}
	if h.RCode != dnsmessage.RCodeSuccess && h.RCode != dnsmessage.RCodeNameError {
		return nil, fmt.Errorf("the server answered %s", h.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, err
	}
	if err := p.SkipAllAnswers(); err != nil {
		return nil, err
	}
	var out []nsec3Record
	for {
		rh, err := p.AuthorityHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) || len(out) == maxNSEC3PerAnswer {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		if rh.Type != typeNSEC3 || !hashOwnerIn(rh.Name.String(), zone) {
			if err := p.SkipAuthority(); err != nil {
				return nil, err
			}
			continue
		}
		rr, err := p.UnknownResource()
		if err != nil {
			return nil, err
		}
		owner, ok := dnssecwire.OwnerHash(rh.Name.String())
		if !ok {
			continue
		}
		params, next, ok := dnssecwire.ParseNSEC3(rr.Data)
		if !ok {
			continue
		}
		out = append(out, nsec3Record{owner: owner, next: next, params: params})
	}
}

// hashOwnerIn reports whether owner is one label directly under zone, as
// the owner of an NSEC3 record of zone's chain is.
func hashOwnerIn(owner, zone string) bool {
	_, rest, ok := strings.Cut(lowerASCII(strings.TrimSuffix(owner, ".")), ".")
	return ok && rest == zone
}
