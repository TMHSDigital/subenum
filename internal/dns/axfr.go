package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Zone transfer limits (#85). A transfer is one TCP stream of messages; these
// bound what a hostile or broken server can make the client read.
const (
	axfrMaxRecords  = 1 << 20
	axfrMaxMessages = 1 << 16
	// axfrMaxNameBytes bounds the bytes of names one transfer holds: a
	// compressed owner costs a few bytes on the wire and up to 253 in memory.
	axfrMaxNameBytes = 4 << 20
)

// MaxTransferNames is the most names one transfer keeps, and the most an
// -axfr attempt keeps over all its servers. A transfer that reaches it, or
// axfrMaxNameBytes, stops and returns what it has with ErrTransferTruncated.
const MaxTransferNames = 100_000

// ErrTransferTruncated is returned by Transfer, with the names read so far,
// when the zone has more names than a transfer keeps, or when an allowed
// transfer is cut off before its closing SOA.
var ErrTransferTruncated = errors.New("zone transfer truncated")

// rcodeNotAuth is NOTAUTH (RFC 2845), which some servers send to refuse a
// transfer; dnsmessage has no constant for it.
const rcodeNotAuth dnsmessage.RCode = 9

// ErrTransferRefused is returned by Transfer when the server answers but
// does not allow a zone transfer, the usual and correct configuration.
var ErrTransferRefused = errors.New("zone transfer refused")

// Transfer asks server ("ip:port") for a full zone transfer (AXFR, RFC 5936)
// of zone over TCP and returns the names in the zone: lowercase, without the
// trailing dot, sorted, without duplicates, and without the apex itself.
// Every record's owner counts, whatever its type. timeout bounds the whole
// transfer, connection included. A zone with more names than a transfer
// keeps returns the names so far and an error wrapping ErrTransferTruncated,
// and so does a transfer cut off after its opening SOA by the timeout, a
// cancel or a read error (that error is wrapped too).
func Transfer(ctx context.Context, server, zone string, timeout time.Duration) ([]string, error) {
	zone = strings.ToLower(strings.TrimSuffix(zone, "."))
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	id := uint16(rand.UintN(1 << 16)) //nolint:gosec // a DNS message ID, not a secret
	query, err := axfrQuery(id, zone)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}

	names := map[string]struct{}{}
	soas, records, held := 0, 0, 0
	for range axfrMaxMessages {
		msg, err := readStreamMessage(conn)
		if err != nil {
			switch {
			case ctx.Err() != nil:
				err = ctx.Err()
			case errors.Is(err, os.ErrDeadlineExceeded):
				// The connection's deadline is the transfer's own, and it
				// can fire just before ctx reports it.
				err = context.DeadlineExceeded
			}
			if soas >= 1 {
				// The server allowed the transfer and the stream was cut
				// off by the deadline, a cancel or the network (#569): the
				// names already read are the zone's, so keep them.
				return sortedNames(names), fmt.Errorf("%w: cut off after %d names: %w", ErrTransferTruncated, len(names), err)
			}
			if ctx.Err() != nil {
				return nil, fmt.Errorf("zone transfer from %s: %w", server, ctx.Err())
			}
			if records == 0 && errors.Is(err, io.EOF) {
				// Closing the connection without an answer is how many
				// servers refuse.
				return nil, ErrTransferRefused
			}
			return nil, fmt.Errorf("zone transfer from %s: %w", server, err)
		}
		done, err := readTransferMessage(msg, id, zone, names, &held, &soas, &records)
		if errors.Is(err, ErrTransferTruncated) {
			return sortedNames(names), fmt.Errorf("%w at %d names", err, len(names))
		}
		if err != nil || done {
			if err != nil {
				return nil, err
			}
			break
		}
	}
	if soas < 2 {
		// Only the message cap ends the loop without the closing SOA: a
		// stream that stops early returns from the read above.
		return nil, fmt.Errorf("zone transfer from %s sent more than %d messages without the closing SOA", server, axfrMaxMessages)
	}
	return sortedNames(names), nil
}

func sortedNames(names map[string]struct{}) []string {
	out := make([]string, 0, len(names))
	for n := range names {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// axfrQuery is a length-prefixed AXFR query for zone.
func axfrQuery(id uint16, zone string) ([]byte, error) {
	name, err := dnsmessage.NewName(zone + ".")
	if err != nil {
		return nil, err
	}
	return buildQuery(id, name, dnsmessage.TypeAXFR, queryOpts{stream: true})
}

// readStreamMessage reads one length-prefixed DNS message from a stream.
func readStreamMessage(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

// readTransferMessage adds the owner names of one transfer message's answers
// under zone to names, counting their bytes in held, and reports whether the
// closing SOA arrived. The first record of a transfer must be the zone's SOA,
// and the next SOA ends it. Reaching MaxTransferNames or axfrMaxNameBytes
// returns ErrTransferTruncated.
func readTransferMessage(msg []byte, id uint16, zone string, names map[string]struct{}, held, soas, records *int) (bool, error) {
	p, hdr, err := startReply(msg, id, "zone transfer")
	if err != nil {
		return false, err
	}
	if hdr.RCode != dnsmessage.RCodeSuccess {
		if hdr.RCode == dnsmessage.RCodeRefused || hdr.RCode == rcodeNotAuth || hdr.RCode == dnsmessage.RCodeNotImplemented {
			return false, ErrTransferRefused
		}
		return false, fmt.Errorf("zone transfer: %s", hdr.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return false, err
	}
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return false, err
		}
		if err := p.SkipAnswer(); err != nil {
			return false, err
		}
		*records++
		if *records > axfrMaxRecords {
			return false, errors.New("zone transfer: too many records")
		}
		if *records == 1 && rh.Type != dnsmessage.TypeSOA {
			// A server that answers the question without a transfer.
			return false, ErrTransferRefused
		}
		if rh.Type == dnsmessage.TypeSOA {
			*soas++
			if *soas == 2 {
				return true, nil
			}
			continue
		}
		// Only host names are kept, as the NSEC walk keeps them: an owner
		// with other bytes in it is not a name the scan can use.
		name := strings.ToLower(strings.TrimSuffix(rh.Name.String(), "."))
		if name != zone && strings.HasSuffix(name, "."+zone) && hostLabels(strings.TrimSuffix(name, "."+zone)) {
			if _, ok := names[name]; ok {
				continue
			}
			if len(names) >= MaxTransferNames || *held+len(name) > axfrMaxNameBytes {
				return false, ErrTransferTruncated
			}
			names[name] = struct{}{}
			*held += len(name)
		}
	}
	if *records == 0 {
		return false, ErrTransferRefused
	}
	return false, nil
}
