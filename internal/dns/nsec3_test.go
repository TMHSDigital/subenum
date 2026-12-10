package dns

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/dnsserver"
	"github.com/TMHSDigital/subenum/internal/dnstest"

	"github.com/TMHSDigital/subenum/internal/dnssecwire"
)

// TestParseNSEC3Params covers #477: the parameters at the start of an NSEC3
// record's data are read, and data too short for them is refused.
func TestParseNSEC3Params(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
		want NSEC3Params
		str  string
		ok   bool
	}{
		{"recommended", []byte{1, 0, 0, 0, 0, 20}, NSEC3Params{Algorithm: 1}, "0 extra iterations, no salt", true},
		{"salted, iterated, opt-out", []byte{1, 1, 0, 12, 4, 0xaa, 0xbb, 0xcc, 0xdd, 20}, NSEC3Params{Algorithm: 1, OptOut: true, Iterations: 12, Salt: []byte{0xaa, 0xbb, 0xcc, 0xdd}}, "12 extra iterations, salt aabbccdd, opt-out", true},
		{"unknown algorithm", []byte{2, 0, 1, 0, 0}, NSEC3Params{Algorithm: 2, Iterations: 256}, "256 extra iterations, no salt, hash algorithm 2", true},
		{"too short", []byte{1, 0, 0, 0}, NSEC3Params{}, "", false},
		{"salt cut off", []byte{1, 0, 0, 0, 4, 0xaa}, NSEC3Params{}, "", false},
		{"empty", nil, NSEC3Params{}, "", false},
	} {
		got, ok := dnssecwire.ParseNSEC3Params(tc.data)
		if ok != tc.ok {
			t.Errorf("%s: ok = %v, want %v", tc.name, ok, tc.ok)
			continue
		}
		if !ok {
			continue
		}
		if got.Algorithm != tc.want.Algorithm || got.OptOut != tc.want.OptOut || got.Iterations != tc.want.Iterations || !bytes.Equal(got.Salt, tc.want.Salt) {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
		if got.String() != tc.str {
			t.Errorf("%s: String() = %q, want %q", tc.name, got.String(), tc.str)
		}
	}
}

// TestProbeDenialNSEC3Params covers #477: the probe of an NSEC3 zone returns
// the parameters of the records the server sent; an NSEC or unsigned zone
// has none.
func TestProbeDenialNSEC3Params(t *testing.T) {
	apex, www := dnsserver.NSEC3Hash("example.test"), dnsserver.NSEC3Hash("www.example.test")
	for _, tc := range []struct {
		name  string
		reply dnstest.Reply
		want  Denial
		nsec3 bool
	}{
		{"a chain's records", dnstest.Reply{RCode: dnstest.NXDomain.RCode, NSEC3: []dnstest.NSEC3{{Zone: "example.test", Hash: apex, Next: www}, {Zone: "example.test", Hash: www, Next: apex}}}, DenialNSEC3, true},
		{"the placeholder record", dnstest.Reply{RCode: dnstest.NXDomain.RCode, Denial: "nsec3"}, DenialNSEC3, true},
		{"NSEC", dnstest.Reply{RCode: dnstest.NXDomain.RCode, Denial: "nsec"}, DenialNSEC, false},
		{"unsigned", dnstest.NXDomain, DenialNone, false},
	} {
		srv := dnstest.Start(t, func(dnstest.Query) dnstest.Reply { return tc.reply })
		d, params, err := ProbeDenial(context.Background(), srv.Addr, "example.test", 5*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if d != tc.want || (params != nil) != tc.nsec3 {
			t.Errorf("%s: denial %q, params %v; want %q, params %v", tc.name, d, params, tc.want, tc.nsec3)
		}
		if params != nil && params.String() != "0 extra iterations, no salt" {
			t.Errorf("%s: params %q", tc.name, params)
		}
	}
}
