package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// queryOpts are what the query builders differ in (#507).
type queryOpts struct {
	recursion bool   // recursion desired: a query to a resolver
	edns      uint16 // the UDP payload an EDNS(0) OPT record advertises; 0 sends none
	dnssecOK  bool   // the OPT record's DO bit, asking for DNSSEC records
	compress  bool   // compress names, as Go's resolver does
	stream    bool   // prefix the 2-byte length a TCP stream needs
}

// buildQuery builds a one-question query for qname and qtype with ID id.
// The resolver's raw lookups, the denial probe and the NSEC walk, the
// delegation check and the zone transfer each wrap it.
func buildQuery(id uint16, qname dnsmessage.Name, qtype dnsmessage.Type, o queryOpts) ([]byte, error) {
	var buf []byte
	if o.stream {
		buf = make([]byte, 2, 512)
	}
	b := dnsmessage.NewBuilder(buf, dnsmessage.Header{ID: id, RecursionDesired: o.recursion})
	if o.compress {
		b.EnableCompression()
	}
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: qname, Type: qtype, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	if o.edns > 0 {
		if err := b.StartAdditionals(); err != nil {
			return nil, err
		}
		var opt dnsmessage.ResourceHeader
		if err := opt.SetEDNS0(int(o.edns), dnsmessage.RCodeSuccess, o.dnssecOK); err != nil {
			return nil, err
		}
		if err := b.OPTResource(opt, dnsmessage.OPTResource{}); err != nil {
			return nil, err
		}
	}
	msg, err := b.Finish()
	if err != nil {
		return nil, err
	}
	if o.stream {
		binary.BigEndian.PutUint16(msg, uint16(len(msg)-2)) //nolint:gosec // a one-question message is far under 64 KiB
	}
	return msg, nil
}

// startReply starts parsing msg and checks that it is a response to the
// query with ID id. what prefixes the error ("denial probe: unexpected
// message"); "" leaves it bare. The callers check the RCODE themselves, as
// each accepts different ones.
func startReply(msg []byte, id uint16, what string) (dnsmessage.Parser, dnsmessage.Header, error) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return p, h, err
	}
	if h.ID != id || !h.Response {
		if what == "" {
			return p, h, errors.New("unexpected message")
		}
		return p, h, errors.New(what + ": unexpected message")
	}
	return p, h, nil
}

// askAuthoritative sends query to server, a name server asked directly,
// over UDP, and again over TCP when the answer is truncated, and returns
// the last answer and how many queries it sent (#507). before, when not
// nil, runs before each query with its network ("udp" or "tcp"): that is
// where a caller paces and counts its queries, and its error ends the
// exchange without sending. timeout, when positive, bounds each query on
// its own; ctx bounds them all.
func askAuthoritative(ctx context.Context, server string, query []byte, timeout time.Duration, before func(network string) error) (reply []byte, sent int, err error) {
	ask := func(network string) ([]byte, error) {
		if before != nil {
			if err := before(network); err != nil {
				return nil, err
			}
		}
		sent++
		qctx := ctx
		if timeout > 0 {
			var cancel context.CancelFunc
			qctx, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}
		return exchange(qctx, network, server, query)
	}
	reply, err = ask("udp")
	if err == nil && truncated(reply) {
		reply, err = ask("tcp")
	}
	return reply, sent, err
}
