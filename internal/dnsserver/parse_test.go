package dnsserver

import (
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// TestParseMXSRV covers #521: the record parsers the server and the lab
// zone parser share accept what the server serves and refuse the rest.
func TestParseMXSRV(t *testing.T) {
	long := strings.Repeat("a.", 130) // a name longer than 255 bytes
	mx, err := ParseMX("5 mail.example.com.")
	if err != nil || mx.Pref != 5 || mx.MX.String() != "mail.example.com." {
		t.Errorf("ParseMX: %+v, %v", mx, err)
	}
	if mx, err := ParseMX("mail.example.com"); err != nil || mx.Pref != 10 {
		t.Errorf("ParseMX without a preference: %+v, %v", mx, err)
	}
	for _, bad := range []string{"70000 mail", "x mail", "10 " + long} {
		if _, err := ParseMX(bad); err == nil {
			t.Errorf("ParseMX(%q) accepted", bad)
		}
	}
	srv, err := ParseSRV("10 5 5060 sip.example.com")
	want := dnsmessage.SRVResource{Priority: 10, Weight: 5, Port: 5060, Target: dnsmessage.MustNewName("sip.example.com.")}
	if err != nil || srv != want {
		t.Errorf("ParseSRV: %+v, %v", srv, err)
	}
	for _, bad := range []string{"10 5 sip", "10 5 70000 sip", "a 5 5060 sip", "10 5 5060 " + long} {
		if _, err := ParseSRV(bad); err == nil {
			t.Errorf("ParseSRV(%q) accepted", bad)
		}
	}
	for addr, want := range map[string]bool{"2001:db8::1": true, "::ffff:192.0.2.1": false, "192.0.2.1": false} {
		if got := IsAAAA(netip.MustParseAddr(addr)); got != want {
			t.Errorf("IsAAAA(%s) = %v, want %v", addr, got, want)
		}
	}
}
