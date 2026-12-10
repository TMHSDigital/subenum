package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dnssecwire"
)

// DNSSEC denial-of-existence record types, shared with the lab server
// (#521).
const (
	typeNSEC  = dnssecwire.TypeNSEC
	typeNSEC3 = dnssecwire.TypeNSEC3
)

// Denial is how a zone proves that a name does not exist (#234).
type Denial string

// Denial values.
const (
	DenialNone  Denial = "none"  // no DNSSEC proof: an unsigned zone
	DenialNSEC  Denial = "nsec"  // plain NSEC: the zone can be walked to list every name
	DenialNSEC3 Denial = "nsec3" // hashed NSEC3: not walkable this way
)

// NSEC3Params are the hashing parameters a zone's NSEC3 records carry
// (RFC 5155 section 3.1) (#477), in the package the lab server shares
// (#521).
type NSEC3Params = dnssecwire.NSEC3Params

// ProbeDenial asks server ("ip:port"), which should be authoritative for
// zone, about a random name that does not exist, with the DNSSEC OK bit
// set, and reports which denial-of-existence records come back. A zone
// signed with plain NSEC can be walked to list every name. It sends one
// query over UDP, and one more over TCP if the answer was truncated; a query
// counter on ctx (WithQueryCounter) counts both (#512). For an NSEC3 zone
// it also returns the parameters of the first well-formed NSEC3 record, nil
// when none is.
func ProbeDenial(ctx context.Context, server, zone string, timeout time.Duration) (Denial, *NSEC3Params, error) {
	zone = strings.ToLower(strings.TrimSuffix(zone, "."))
	name := RandomLabel() + "." + zone + "."
	id := uint16(rand.UintN(1 << 16)) //nolint:gosec // a DNS message ID, not a secret
	query, err := denialQuery(id, name)
	if err != nil {
		return "", nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	counter, _ := ctx.Value(queryCounterKey{}).(*atomic.Int64)
	resp, _, err := askAuthoritative(ctx, server, query, 0, func(string) error {
		if counter != nil {
			counter.Add(1)
		}
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	return readDenial(resp, id)
}

// denialQuery is an A query for name, recursion not desired, with an EDNS0
// OPT record asking for DNSSEC records.
func denialQuery(id uint16, name string) ([]byte, error) {
	qname, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, err
	}
	return buildQuery(id, qname, dnsmessage.TypeA, queryOpts{edns: 4096, dnssecOK: true})
}

// exchange sends query over network ("udp" or "tcp") and returns the reply.
// Cancelling ctx ends a read in progress, as for the resolver's own raw
// lookups and zone transfers (#507). A UDP reply is read into a buffer the
// size of the payload the query advertises; a datagram longer than that
// comes back marked truncated, so the caller asks again over TCP.
func exchange(ctx context.Context, network, server string, query []byte) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if network == "tcp" {
		msg := binary.BigEndian.AppendUint16(nil, uint16(len(query))) //nolint:gosec // a one-question query is far under 64 KiB
		if _, err := conn.Write(append(msg, query...)); err != nil {
			return nil, err
		}
		return readStreamMessage(conn)
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	// One byte over the advertised size tells a cut datagram from one that
	// fits exactly.
	buf := make([]byte, advertisedPayload(query)+1)
	n, err := conn.Read(buf)
	// A datagram longer than buf is cut to fit: silently on Linux, with
	// WSAEMSGSIZE on Windows.
	if err != nil && n < len(buf) {
		return nil, err
	}
	if n == len(buf) && n > 3 {
		buf[2] |= 0x02 // the TC bit
	}
	return buf[:n], nil
}

// advertisedPayload is the UDP payload size query's EDNS(0) record
// advertises, or 512 without one (RFC 1035).
func advertisedPayload(query []byte) int {
	var p dnsmessage.Parser
	if _, err := p.Start(query); err != nil {
		return 512
	}
	if p.SkipAllQuestions() != nil || p.SkipAllAnswers() != nil || p.SkipAllAuthorities() != nil {
		return 512
	}
	for {
		h, err := p.AdditionalHeader()
		if err != nil {
			return 512
		}
		if h.Type == dnsmessage.TypeOPT {
			return max(int(h.Class), 512)
		}
		if p.SkipAdditional() != nil {
			return 512
		}
	}
}

func truncated(msg []byte) bool {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	return err == nil && h.Truncated
}

// readDenial reports which denial records an answer's authority section
// carries, and the parameters of its first well-formed NSEC3 record.
func readDenial(msg []byte, id uint16) (Denial, *NSEC3Params, error) {
	p, h, err := startReply(msg, id, "denial probe")
	if err != nil {
		return "", nil, err
	}
	if h.RCode != dnsmessage.RCodeSuccess && h.RCode != dnsmessage.RCodeNameError {
		return "", nil, fmt.Errorf("denial probe: %s", h.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return "", nil, err
	}
	if err := p.SkipAllAnswers(); err != nil {
		return "", nil, err
	}
	denial := DenialNone
	var params *NSEC3Params
	for {
		rh, err := p.AuthorityHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return denial, params, nil
		}
		if err != nil {
			return "", nil, err
		}
		switch rh.Type {
		case typeNSEC:
			return DenialNSEC, nil, nil
		case typeNSEC3:
			denial = DenialNSEC3
			if params == nil {
				res, err := p.UnknownResource()
				if err != nil {
					return "", nil, err
				}
				if np, ok := dnssecwire.ParseNSEC3Params(res.Data); ok {
					params = &np
				}
				continue
			}
		}
		if err := p.SkipAuthority(); err != nil {
			return "", nil, err
		}
	}
}
