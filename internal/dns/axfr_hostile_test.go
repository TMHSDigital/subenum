package dns

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// AXFR and NSEC answers come from servers the scan does not control, so
// their parsers are tested against malformed and hostile input (#257).

// rr is one answer record for msgWith: an owner name and a type, SOA or A.
type rr struct {
	name string
	typ  dnsmessage.Type
}

// msgWith builds a DNS message with the given header and answers, and
// authorities of the given types (NSEC records are opaque to the builder,
// so they are added as unknown resources).
func msgWith(t testing.TB, hdr dnsmessage.Header, answers []rr, authorities ...dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, hdr)
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(b.StartAnswers())
	for _, a := range answers {
		h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(a.name), Class: dnsmessage.ClassINET, TTL: 60}
		switch a.typ {
		case dnsmessage.TypeSOA:
			must(b.SOAResource(h, dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.example.test."), MBox: dnsmessage.MustNewName("admin.example.test."), Serial: 1}))
		default:
			must(b.AResource(h, dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}))
		}
	}
	must(b.StartAuthorities())
	for _, typ := range authorities {
		h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example.test."), Type: typ, Class: dnsmessage.ClassINET, TTL: 60}
		must(b.UnknownResource(h, dnsmessage.UnknownResource{Type: typ, Data: []byte{0}}))
	}
	msg, err := b.Finish()
	must(err)
	return msg
}

func TestReadTransferMessageRejectsBadMessages(t *testing.T) {
	const id = 42
	ok := dnsmessage.Header{ID: id, Response: true}
	soa := rr{"example.test.", dnsmessage.TypeSOA}
	www := rr{"www.example.test.", dnsmessage.TypeA}
	for _, tc := range []struct {
		name    string
		msg     []byte
		records int // records already read before this message
		want    string
		refused bool
	}{
		{name: "other ID", msg: msgWith(t, dnsmessage.Header{ID: id + 1, Response: true}, []rr{soa}), want: "unexpected message"},
		{name: "a query, not a response", msg: msgWith(t, dnsmessage.Header{ID: id}, []rr{soa}), want: "unexpected message"},
		{name: "SERVFAIL", msg: msgWith(t, dnsmessage.Header{ID: id, Response: true, RCode: dnsmessage.RCodeServerFailure}, nil), want: "ServerFailure"},
		{name: "first record not SOA", msg: msgWith(t, ok, []rr{www, soa}), refused: true},
		{name: "empty answer", msg: msgWith(t, ok, nil), refused: true},
		{name: "past the record cap", msg: msgWith(t, ok, []rr{www}), records: axfrMaxRecords, want: "too many records"},
		{name: "garbage", msg: []byte{0, 42, 0x80}, want: ""},
	} {
		records, soas := tc.records, 1
		_, err := readTransferMessage(tc.msg, id, "example.test", map[string]struct{}{}, new(int), &soas, &records)
		switch {
		case err == nil:
			t.Errorf("%s: accepted", tc.name)
		case tc.refused && !errors.Is(err, ErrTransferRefused):
			t.Errorf("%s: err = %v, want ErrTransferRefused", tc.name, err)
		case !tc.refused && !strings.Contains(err.Error(), tc.want):
			t.Errorf("%s: err = %v, want it to contain %q", tc.name, err, tc.want)
		}
	}
}

// TestReadTransferMessageNameBytes: long names stop a transfer at the byte
// bound before the name count is reached.
func TestReadTransferMessageNameBytes(t *testing.T) {
	long := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + ".example.test."
	msg := msgWith(t, dnsmessage.Header{ID: 1, Response: true}, []rr{{"x." + long, dnsmessage.TypeA}, {"y." + long, dnsmessage.TypeA}})
	names, held, soas, records := map[string]struct{}{}, axfrMaxNameBytes-200, 1, 1
	_, err := readTransferMessage(msg, 1, "example.test", names, &held, &soas, &records)
	if !errors.Is(err, ErrTransferTruncated) || len(names) != 1 {
		t.Errorf("err = %v with %d names, want ErrTransferTruncated after 1", err, len(names))
	}
}

// tcpServer accepts one connection, reads the AXFR query, and hands the
// query's ID and the connection to serve.
func tcpServer(t *testing.T, serve func(id uint16, conn net.Conn)) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		query, err := readStreamMessage(conn)
		if err != nil || len(query) < 2 {
			return
		}
		serve(binary.BigEndian.Uint16(query), conn)
	}()
	return ln.Addr().String()
}

func writeFramed(conn io.Writer, msg []byte) {
	_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...)) //nolint:gosec // test messages are small
}

func TestTransferFromHostileServers(t *testing.T) {
	soa := rr{"example.test.", dnsmessage.TypeSOA}
	www := rr{"www.example.test.", dnsmessage.TypeA}
	t.Run("stream ends before the closing SOA", func(t *testing.T) {
		addr := tcpServer(t, func(id uint16, conn net.Conn) {
			writeFramed(conn, msgWith(t, dnsmessage.Header{ID: id, Response: true}, []rr{soa, www}))
		})
		// #569: the server allowed the transfer, so the names read before
		// the cut are kept and the transfer reads as allowed but stopped.
		names, err := Transfer(context.Background(), addr, "example.test", 5*time.Second)
		if !errors.Is(err, ErrTransferTruncated) || !errors.Is(err, io.EOF) {
			t.Errorf("err = %v, want ErrTransferTruncated wrapping io.EOF", err)
		}
		if !slices.Equal(names, []string{"www.example.test"}) {
			t.Errorf("names = %v, want the name read before the cut", names)
		}
	})
	t.Run("deadline mid-stream keeps the names", func(t *testing.T) {
		// #569: a large zone still streaming at the deadline was reported
		// as an error, and every name it had sent was dropped.
		hold := make(chan struct{})
		t.Cleanup(func() { close(hold) })
		addr := tcpServer(t, func(id uint16, conn net.Conn) {
			writeFramed(conn, msgWith(t, dnsmessage.Header{ID: id, Response: true}, []rr{soa}))
			for i := range 20 {
				writeFramed(conn, msgWith(t, dnsmessage.Header{ID: id, Response: true}, []rr{{fmt.Sprintf("h%d.example.test.", i), dnsmessage.TypeA}}))
			}
			<-hold // still "streaming" when the deadline comes
		})
		names, err := Transfer(context.Background(), addr, "example.test", 500*time.Millisecond)
		if !errors.Is(err, ErrTransferTruncated) || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v, want ErrTransferTruncated wrapping the deadline", err)
		}
		if len(names) != 20 {
			t.Errorf("kept %d names, want 20", len(names))
		}
	})
	t.Run("message cap without the closing SOA", func(t *testing.T) {
		// #547: after the opening SOA a server may send empty messages for
		// ever; the transfer stops at axfrMaxMessages and says why.
		addr := tcpServer(t, func(id uint16, conn net.Conn) {
			w := bufio.NewWriter(conn)
			writeFramed(w, msgWith(t, dnsmessage.Header{ID: id, Response: true}, []rr{soa}))
			empty := msgWith(t, dnsmessage.Header{ID: id, Response: true}, nil)
			for range axfrMaxMessages {
				writeFramed(w, empty)
			}
			_ = w.Flush()
		})
		_, err := Transfer(context.Background(), addr, "example.test", 30*time.Second)
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("more than %d messages without the closing SOA", axfrMaxMessages)) {
			t.Errorf("err = %v, want the message-cap error", err)
		}
	})
	t.Run("partial length prefix", func(t *testing.T) {
		addr := tcpServer(t, func(_ uint16, conn net.Conn) { _, _ = conn.Write([]byte{0}) })
		if _, err := Transfer(context.Background(), addr, "example.test", 5*time.Second); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("err = %v, want io.ErrUnexpectedEOF", err)
		}
	})
	t.Run("message shorter than its prefix", func(t *testing.T) {
		addr := tcpServer(t, func(_ uint16, conn net.Conn) { _, _ = conn.Write([]byte{0, 200, 1, 2, 3}) })
		if _, err := Transfer(context.Background(), addr, "example.test", 5*time.Second); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("err = %v, want io.ErrUnexpectedEOF", err)
		}
	})
	t.Run("more names than a transfer keeps", func(t *testing.T) {
		addr := tcpServer(t, func(id uint16, conn net.Conn) {
			writeFramed(conn, msgWith(t, dnsmessage.Header{ID: id, Response: true}, []rr{soa}))
			for m := 0; m*1000 <= MaxTransferNames; m++ {
				batch := make([]rr, 1000)
				for i := range batch {
					batch[i] = rr{fmt.Sprintf("h%d.example.test.", m*1000+i), dnsmessage.TypeA}
				}
				writeFramed(conn, msgWith(t, dnsmessage.Header{ID: id, Response: true}, batch))
			}
			writeFramed(conn, msgWith(t, dnsmessage.Header{ID: id, Response: true}, []rr{soa}))
		})
		names, err := Transfer(context.Background(), addr, "example.test", 10*time.Second)
		if !errors.Is(err, ErrTransferTruncated) {
			t.Fatalf("err = %v, want ErrTransferTruncated", err)
		}
		if len(names) != MaxTransferNames {
			t.Errorf("kept %d names, want %d", len(names), MaxTransferNames)
		}
	})
	t.Run("cancelled mid-transfer", func(t *testing.T) {
		hold := make(chan struct{})
		t.Cleanup(func() { close(hold) })
		addr := tcpServer(t, func(id uint16, conn net.Conn) {
			writeFramed(conn, msgWith(t, dnsmessage.Header{ID: id, Response: true}, []rr{soa, www}))
			<-hold // then nothing more
		})
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(200*time.Millisecond, cancel)
		start := time.Now()
		_, err := Transfer(ctx, addr, "example.test", 10*time.Second)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
		if time.Since(start) > 3*time.Second {
			t.Errorf("Transfer took %v to stop after the cancel", time.Since(start))
		}
	})
}

func TestReadDenial(t *testing.T) {
	const id = 7
	nx := dnsmessage.Header{ID: id, Response: true, RCode: dnsmessage.RCodeNameError}
	for _, tc := range []struct {
		name string
		msg  []byte
		want Denial
		err  string
	}{
		{"NSEC", msgWith(t, nx, nil, typeNSEC), DenialNSEC, ""},
		{"NSEC3", msgWith(t, nx, nil, typeNSEC3, typeNSEC3), DenialNSEC3, ""},
		{"NSEC wins over NSEC3", msgWith(t, nx, nil, typeNSEC3, typeNSEC), DenialNSEC, ""},
		{"unsigned", msgWith(t, nx, nil, dnsmessage.TypeSOA), DenialNone, ""},
		{"other ID", msgWith(t, dnsmessage.Header{ID: id + 1, Response: true}, nil), "", "unexpected message"},
		{"SERVFAIL", msgWith(t, dnsmessage.Header{ID: id, Response: true, RCode: dnsmessage.RCodeServerFailure}, nil), "", "ServerFailure"},
		{"garbage", []byte{0, 7, 0x80, 0, 0, 1}, "", ""},
	} {
		got, _, err := readDenial(tc.msg, id)
		switch {
		case tc.err == "" && tc.want != "" && (err != nil || got != tc.want):
			t.Errorf("%s: %q, %v; want %q", tc.name, got, err, tc.want)
		case tc.want == "" && err == nil:
			t.Errorf("%s: accepted as %q", tc.name, got)
		case tc.want == "" && !strings.Contains(err.Error(), tc.err):
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.err)
		}
	}
}

// FuzzReadTransferMessage: no input makes the transfer parser panic, loop
// or admit a name outside the zone.
func FuzzReadTransferMessage(f *testing.F) {
	ok := dnsmessage.Header{ID: 1, Response: true}
	f.Add(msgWith(f, ok, []rr{{"example.test.", dnsmessage.TypeSOA}, {"www.example.test.", dnsmessage.TypeA}}))
	f.Add(msgWith(f, ok, []rr{{"www.example.test.", dnsmessage.TypeA}}))
	f.Add([]byte{0, 1, 0x80, 0, 0, 0, 0, 1})
	f.Fuzz(func(t *testing.T, msg []byte) {
		names := map[string]struct{}{}
		soas, records := 0, 0
		_, _ = readTransferMessage(msg, 1, "example.test", names, new(int), &soas, &records)
		for n := range names {
			if !strings.HasSuffix(n, ".example.test") {
				t.Errorf("admitted %q, outside the zone", n)
			}
		}
	})
}

// FuzzReadDenial: no input makes the denial parser panic.
func FuzzReadDenial(f *testing.F) {
	f.Add(msgWith(f, dnsmessage.Header{ID: 1, Response: true, RCode: dnsmessage.RCodeNameError}, nil, typeNSEC))
	f.Add([]byte{0, 1, 0x80})
	f.Fuzz(func(_ *testing.T, msg []byte) { _, _, _ = readDenial(msg, 1) })
}

// TestReadTransferMessageKeepsOnlyHostNames: owners that are not host
// names (control bytes, spaces, a wildcard) are not returned.
func TestReadTransferMessageKeepsOnlyHostNames(t *testing.T) {
	msg := msgWith(t, dnsmessage.Header{ID: 1, Response: true}, []rr{
		{"example.test.", dnsmessage.TypeSOA},
		{"www.example.test.", dnsmessage.TypeA},
		{"evil\x1b[2J.example.test.", dnsmessage.TypeA},
		{"two words.example.test.", dnsmessage.TypeA},
		{"*.dev.example.test.", dnsmessage.TypeA},
		{"_sip._tcp.example.test.", dnsmessage.TypeA},
		{"example.test.", dnsmessage.TypeSOA},
	})
	names := map[string]struct{}{}
	soas, records := 0, 0
	if done, err := readTransferMessage(msg, 1, "example.test", names, new(int), &soas, &records); err != nil || !done {
		t.Fatalf("done %v, err %v", done, err)
	}
	got := slices.Sorted(maps.Keys(names))
	if want := []string{"_sip._tcp.example.test", "www.example.test"}; !slices.Equal(got, want) {
		t.Errorf("names %q, want %q", got, want)
	}
}
