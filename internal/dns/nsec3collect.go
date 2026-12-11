package dns

import (
	"bytes"
	"context"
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

// gapTries bounds the random names tried in search of one whose hash no
// collected record covers; a small gap in a large ring needs many.
const gapTries = 200_000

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
		case len(r.owners) >= MaxNSEC3Hashes:
			res.Stop = fmt.Sprintf("it holds %d hashes, the most one collection keeps", MaxNSEC3Hashes)
			return res
		case useless >= uselessLimit:
			res.Stop = fmt.Sprintf("%d answers in a row added no NSEC3 record", uselessLimit)
			return res
		}
		name, ok := uncoveredName(&r, zone, p)
		if !ok {
			res.Stop = "no name could be found in the spans not yet proved empty"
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

// uncoveredName returns a random name under zone whose hash no record in r
// covers, so asking about it proves a new span empty.
func uncoveredName(r *ring, zone string, p dnssecwire.NSEC3Params) (string, bool) {
	for range gapTries {
		label := randomLabel()
		name := label + "." + zone
		if !r.covered(dnssecwire.Hash(name, p)) {
			return name, true
		}
	}
	return "", false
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
