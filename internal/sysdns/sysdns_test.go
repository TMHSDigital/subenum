package sysdns

import (
	"errors"
	"net"
	"strings"
	"testing"
)

// TestParseResolvConf covers #530 and #591: the nameservers with a plain IP
// are the system resolvers, up to three, as a -dns-server list, so one that
// is down is failed over; comments, other options, zoned and link-local
// addresses are passed over.
func TestParseResolvConf(t *testing.T) {
	for _, tc := range []struct{ conf, want string }{
		{"# generated\nsearch example.net\nnameserver 192.0.2.53\nnameserver 192.0.2.54\n", "192.0.2.53:53,192.0.2.54:53"},
		{"nameserver fe80::1%eth0\nnameserver fe80::2\nnameserver 2001:db8::53\n", "[2001:db8::53]:53"},
		{"options edns0\n nameserver 127.0.0.53\n", "127.0.0.53:53"},
		{"nameserver 192.0.2.1\nnameserver 192.0.2.2\nnameserver 192.0.2.1\nnameserver 192.0.2.3\nnameserver 192.0.2.4\n", "192.0.2.1:53,192.0.2.2:53,192.0.2.3:53"},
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

// TestPick covers #591 for the Windows adapters: the lowest metric first,
// each adapter's servers in order, an IPv6 link-local server (undialable
// without its zone) and an unspecified one skipped, an IPv4 link-local one
// (a cloud VPC's resolver) kept.
func TestPick(t *testing.T) {
	ip := net.ParseIP
	got := pick([]candidate{
		{ip("192.0.2.9"), 50},
		{ip("fe80::1"), 5},
		{ip("::"), 5},
		{ip("2001:db8::53"), 5},
		{ip("169.254.169.253"), 10},
		{ip("192.0.2.10"), 50},
	})
	if want := "[2001:db8::53]:53,169.254.169.253:53,192.0.2.9:53"; got != want {
		t.Errorf("pick = %q, want %q", got, want)
	}
	if got := pick([]candidate{{ip("fe80::1"), 1}}); got != "" {
		t.Errorf("pick of a link-local server alone = %q, want none", got)
	}
}

// TestServer checks that this machine's resolver is found and is an
// ip:port, or that the error says why not.
func TestServer(t *testing.T) {
	addr, err := Server()
	if err != nil {
		t.Skipf("no system resolver here: %v", err)
	}
	for _, a := range strings.Split(addr, ",") {
		host, port, err := net.SplitHostPort(a)
		if err != nil || net.ParseIP(host) == nil || port != "53" {
			t.Errorf("Server() = %q, want a list of ip:53", addr)
		}
	}
}

func TestIs(t *testing.T) {
	if !Is("system") || !Is(" System ") || Is("8.8.8.8") {
		t.Error("Is does not match the system value as documented")
	}
}
