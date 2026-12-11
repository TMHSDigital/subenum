package dns

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Several trusted resolvers (#531). A -dns-server list spreads the trusted
// queries across its servers in turn, and a server that keeps failing is
// benched for a while so the others carry the run. One server's answer is
// enough: two public resolvers can disagree on geo-balanced names, so
// agreement is not asked for.
const (
	benchAfter = 3                // failures in a row that bench a server
	benchFor   = 30 * time.Second // how long a benched server is skipped
)

// serverHealth is one trusted server's recent record: a timeout, a dial
// error or a REFUSED answer is a failure, any other answer a success.
type serverHealth struct {
	mu    sync.Mutex
	fails int
	until time.Time // benched until then
}

func (h *serverHealth) fail() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.fails++
	if h.fails >= benchAfter {
		h.until = time.Now().Add(benchFor)
		h.fails = 0
	}
}

func (h *serverHealth) ok() {
	h.mu.Lock()
	h.fails = 0
	h.mu.Unlock()
}

func (h *serverHealth) benched(now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return now.Before(h.until)
}

// noteRead records what a read of one DNS response says about the server:
// msg is the start of the message (the header's RCODE is in its fourth byte).
func (h *serverHealth) noteRead(msg []byte, err error) {
	var ne net.Error
	switch {
	case errors.Is(err, context.Canceled):
		// The lookup was abandoned; that says nothing of the server.
	case err != nil && errors.As(err, &ne) && ne.Timeout():
		h.fail()
	case err != nil && !errors.Is(err, io.EOF):
		h.fail()
	case len(msg) >= 4 && msg[3]&0x0f == rcodeRefused:
		h.fail()
	case len(msg) >= 4:
		h.ok()
	}
}

// rcodeRefused is RCODE 5, the usual sign of a server shedding load.
const rcodeRefused = 5

// multiDialer dials the servers of a -dns-server list in turn, skipping a
// benched one while another is not.
type multiDialer struct {
	members []dialer
	health  []*serverHealth
	mu      sync.Mutex
	turn    int // the member whose turn is next
}

func newMultiDialer(timeout time.Duration, servers []string, budget *idleBudget) *multiDialer {
	if budget == nil {
		// The list's UDP sockets share one cap, as a pool's do.
		budget = newIdleBudget()
	}
	m := &multiDialer{}
	for _, s := range servers {
		h := &serverHealth{}
		d := newDialer(timeout, s, budget)
		if u, ok := d.(*udpDialer); ok {
			u.health = h // its pooled sockets report their reads
		}
		m.members = append(m.members, d)
		m.health = append(m.health, h)
	}
	return m
}

// pick returns the member to dial next: the next in turn that is not
// benched, or the next in turn when all are.
func (m *multiDialer) pick() int {
	m.mu.Lock()
	start := m.turn
	m.turn = (m.turn + 1) % len(m.members)
	m.mu.Unlock()
	now := time.Now()
	for i := range m.members {
		if j := (start + i) % len(m.members); !m.health[j].benched(now) {
			return j
		}
	}
	return start
}

func (m *multiDialer) dial(ctx context.Context, network string) (net.Conn, error) {
	i := m.pick()
	c, err := m.members[i].dial(ctx, network)
	if err != nil {
		if ctx.Err() == nil {
			m.health[i].fail()
		}
		return nil, err
	}
	if _, ok := c.(*pooledUDPConn); ok {
		return c, nil // a net.PacketConn must stay one; its pool reports
	}
	return &healthConn{Conn: c, h: m.health[i]}, nil
}

func (m *multiDialer) closeIdle() {
	for _, d := range m.members {
		if c, ok := d.(idleCloser); ok {
			c.closeIdle()
		}
	}
}

// healthConn reports a stream connection's first response (TCP, DoT or
// DoH, where the message follows a two-byte length) to its server's record,
// or the error that stopped it: DoH exchanges each query inside Write, so
// an HTTP refusal or timeout surfaces there, not on Read (#553).
type healthConn struct {
	net.Conn
	h    *serverHealth
	hdr  []byte
	done bool
}

func (c *healthConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.done {
		return n, err
	}
	if len(c.hdr) < 6 {
		c.hdr = append(c.hdr, p[:min(n, 6-len(c.hdr))]...)
	}
	switch {
	case len(c.hdr) == 6:
		c.done = true
		c.h.noteRead(c.hdr[2:], nil)
	case err != nil:
		c.done = true
		c.h.noteRead(nil, err)
	}
	return n, err
}

func (c *healthConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil && !c.done {
		c.done = true
		c.h.noteRead(nil, err)
	}
	return n, err
}
