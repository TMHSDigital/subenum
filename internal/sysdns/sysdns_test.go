package sysdns

import (
	"errors"
	"net"
	"strings"
	"testing"
)

// TestParseResolvConf covers #530: the first nameserver with a plain IP is
// the system resolver; comments, other options and zoned addresses are
// passed over.
func TestParseResolvConf(t *testing.T) {
	for _, tc := range []struct{ conf, want string }{
		{"# generated\nsearch example.net\nnameserver 192.0.2.53\nnameserver 192.0.2.54\n", "192.0.2.53:53"},
		{"nameserver fe80::1%eth0\nnameserver 2001:db8::53\n", "[2001:db8::53]:53"},
		{"options edns0\n nameserver 127.0.0.53\n", "127.0.0.53:53"},
	} {
		got, err := parseResolvConf(strings.NewReader(tc.conf))
		if err != nil || got != tc.want {
			t.Errorf("%q: %q, %v; want %q", tc.conf, got, err, tc.want)
		}
	}
	if _, err := parseResolvConf(strings.NewReader("search example.net\n")); !errors.Is(err, errNone) {
		t.Errorf("no nameserver: %v", err)
	}
}

// TestServer checks that this machine's resolver is found and is an
// ip:port, or that the error says why not.
func TestServer(t *testing.T) {
	addr, err := Server()
	if err != nil {
		t.Skipf("no system resolver here: %v", err)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) == nil || port != "53" {
		t.Errorf("Server() = %q, want ip:53", addr)
	}
}

func TestIs(t *testing.T) {
	if !Is("system") || !Is(" System ") || Is("8.8.8.8") {
		t.Error("Is does not match the system value as documented")
	}
}
