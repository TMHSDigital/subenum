package dns

import (
	"context"
	"net"
	"testing"
	"time"
)

// udpServer answers each datagram on 127.0.0.1 with reply(query), or not at
// all when reply returns nil.
func udpServer(t *testing.T, reply func(query []byte) []byte) string {
	t.Helper()
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if out := reply(buf[:n]); out != nil {
				_, _ = pc.WriteTo(out, addr)
			}
		}
	}()
	return pc.LocalAddr().String()
}

// TestExchangeCancel covers #507: cancelling the context ends a read that
// would otherwise wait out the deadline.
func TestExchangeCancel(t *testing.T) {
	addr := udpServer(t, func([]byte) []byte { return nil })
	query, err := denialQuery(1, "example.test.")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	if _, err := exchange(ctx, "udp", addr, query); err == nil {
		t.Fatal("a cancelled exchange returned a reply")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the cancelled exchange took %v, want it to end at the cancel", d)
	}
}

// TestExchangeCutDatagram covers #507: a UDP reply longer than the payload
// the query advertises comes back marked truncated, and one that fits does
// not.
func TestExchangeCutDatagram(t *testing.T) {
	for _, tc := range []struct {
		name  string
		build func(uint16, string) ([]byte, error)
		size  int
		cut   bool
	}{
		{"EDNS 4096, fits", denialQuery, 4096, false},
		{"EDNS 4096, longer", denialQuery, 5000, true},
		{"no EDNS, longer than 512", delegationQuery, 600, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := udpServer(t, func(q []byte) []byte {
				out := make([]byte, tc.size)
				copy(out, q[:2]) // the ID
				out[2] = 0x80    // QR
				return out
			})
			query, err := tc.build(7, "example.test.")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			reply, err := exchange(ctx, "udp", addr, query)
			if err != nil {
				t.Fatal(err)
			}
			if truncated(reply) != tc.cut {
				t.Errorf("%d-byte reply: truncated %v, want %v", tc.size, truncated(reply), tc.cut)
			}
		})
	}
}

// TestAdvertisedPayload: the EDNS(0) size a query advertises, or 512.
func TestAdvertisedPayload(t *testing.T) {
	q, err := denialQuery(1, "example.test.")
	if err != nil {
		t.Fatal(err)
	}
	if got := advertisedPayload(q); got != 4096 {
		t.Errorf("denial query: %d, want 4096", got)
	}
	if q, err = delegationQuery(1, "example.test."); err != nil {
		t.Fatal(err)
	}
	if got := advertisedPayload(q); got != 512 {
		t.Errorf("delegation query: %d, want 512", got)
	}
	if got := advertisedPayload([]byte{1, 2}); got != 512 {
		t.Errorf("garbage: %d, want 512", got)
	}
}
