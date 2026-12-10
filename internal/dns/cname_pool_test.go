package dns

import (
	"context"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// lateDeadlineConn is a connection that never answers. It records a
// SetDeadline that arrives after Close, and is slow to set a deadline that
// has already passed, as a goroutine scheduled late would be.
type lateDeadlineConn struct {
	net.Conn // nil: only the methods below are called

	mu         sync.Mutex
	deadline   time.Time
	closed     bool
	afterClose bool
}

func (c *lateDeadlineConn) Write(p []byte) (int, error) { return len(p), nil }

func (c *lateDeadlineConn) Read([]byte) (int, error) {
	c.mu.Lock()
	d := c.deadline
	c.mu.Unlock()
	// A little past the deadline, so the context's own callback has started
	// by the time the read gives up.
	time.Sleep(time.Until(d) + 20*time.Millisecond)
	return 0, os.ErrDeadlineExceeded
}

func (c *lateDeadlineConn) SetDeadline(t time.Time) error {
	if !t.After(time.Now()) {
		time.Sleep(50 * time.Millisecond)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		c.afterClose = true
	}
	c.deadline = t
	return nil
}

func (c *lateDeadlineConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return nil
}

// TestRawExchangeLeavesNoLateDeadline covers #512: when a raw lookup times
// out, the callback that interrupts its connection has finished before the
// connection is closed, which is when a pooled socket goes back to the
// pool. Run later, it would set a past deadline on a socket the next lookup
// already holds.
func TestRawExchangeLeavesNoLateDeadline(t *testing.T) {
	conn := &lateDeadlineConn{}
	resolver := &net.Resolver{Dial: func(context.Context, string, string) (net.Conn, error) { return conn, nil }}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := resolverExchange(ctx, resolver, "tcp", dnsmessage.MustNewName("www.example.com."), dnsmessage.TypeCNAME); err == nil {
		t.Fatal("the exchange with a silent server succeeded")
	}
	time.Sleep(150 * time.Millisecond)
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if !conn.closed {
		t.Fatal("the connection was not closed")
	}
	if conn.afterClose {
		t.Error("a deadline was set on the connection after it was closed")
	}
}
