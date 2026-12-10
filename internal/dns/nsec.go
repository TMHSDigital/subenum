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
)

// DNSSEC denial-of-existence record types; dnsmessage has no constants for
// them.
const (
	typeNSEC  dnsmessage.Type = 47
	typeNSEC3 dnsmessage.Type = 50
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
// (RFC 5155 section 3.1) (#477).
type NSEC3Params struct {
	Algorithm  uint8  // 1 is SHA-1, the only one defined
	OptOut     bool   // the record may span unsigned delegations
	Iterations uint16 // extra hash iterations; RFC 9276 recommends 0
	Salt       []byte // RFC 9276 recommends none
}

// String describes the parameters for a log line.
func (p NSEC3Params) String() string {
	s := fmt.Sprintf("%d extra iterations", p.Iterations)
	if len(p.Salt) == 0 {
		s += ", no salt"
	} else {
		s += fmt.Sprintf(", salt %x", p.Salt)
	}
	if p.OptOut {
		s += ", opt-out"
	}
	if p.Algorithm != 1 {
		s += fmt.Sprintf(", hash algorithm %d", p.Algorithm)
	}
	return s
}

// parseNSEC3Params reads the parameters at the start of an NSEC3 record's
// data: algorithm, flags, iterations, and the salt after its length.
func parseNSEC3Params(data []byte) (NSEC3Params, bool) {
	if len(data) < 5 || len(data) < 5+int(data[4]) {
		return NSEC3Params{}, false
	}
	return NSEC3Params{
		Algorithm:  data[0],
		OptOut:     data[1]&1 != 0,
		Iterations: binary.BigEndian.Uint16(data[2:4]),
		Salt:       append([]byte(nil), data[5:5+int(data[4])]...),
	}, true
}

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

	sent, _ := ctx.Value(queryCounterKey{}).(*atomic.Int64)
	count := func() {
		if sent != nil {
			sent.Add(1)
		}
	}
	count()
	resp, err := exchange(ctx, "udp", server, query)
	if err != nil {
		return "", nil, err
	}
	if truncated(resp) {
		count()
		if resp, err = exchange(ctx, "tcp", server, query); err != nil {
			return "", nil, err
		}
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
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: qname, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	if err := b.StartAdditionals(); err != nil {
		return nil, err
	}
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(4096, dnsmessage.RCodeSuccess, true); err != nil {
		return nil, err
	}
	if err := b.OPTResource(opt, dnsmessage.OPTResource{}); err != nil {
		return nil, err
	}
	return b.Finish()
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
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return "", nil, err
	}
	if h.ID != id || !h.Response {
		return "", nil, errors.New("denial probe: unexpected message")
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
				if np, ok := parseNSEC3Params(res.Data); ok {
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
