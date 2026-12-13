package dns

import (
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dnssecwire"
)

// nameLimitsOK reports whether name keeps the DNS name limits a parser must
// enforce on what a server sent: at most 253 characters and labels of 1 to
// 63. A label may hold any other byte; the walk keeps only host-name labels
// in its results (hostLabels).
func nameLimitsOK(name string) bool {
	if len(name) > 253 {
		return false
	}
	for _, l := range strings.Split(name, ".") {
		if l == "" || len(l) > 63 {
			return false
		}
	}
	return true
}

// hostNameOK is nameLimitsOK for a host name: no spaces or control bytes
// either.
func hostNameOK(name string) bool {
	return nameLimitsOK(name) && !strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r == 0x7f })
}

// FuzzReadCoveringNSEC (#470): no reply from a walked zone's server makes
// the NSEC parser panic, and a next name it accepts keeps DNS name limits.
func FuzzReadCoveringNSEC(f *testing.F) {
	const id, qname = 1, "\x00.example.test"
	f.Add(coveringReply(f, id, true, dnsmessage.RCodeNameError, "x.example.test", "example.test", "api.example.test"))
	f.Add(coveringReply(f, id, true, dnsmessage.RCodeSuccess, "x.example.test", "", ""))
	f.Add([]byte{0, 1, 0x81, 0x83, 0, 0, 0, 0, 0, 1, 0, 0})
	f.Fuzz(func(t *testing.T, msg []byte) {
		next, err := readCoveringNSEC(msg, id, qname)
		if err == nil && next != "" && !nameLimitsOK(next) {
			t.Errorf("accepted next name %q", next)
		}
	})
}

// FuzzFormatHTTPS (#470): no HTTPS answer makes the record formatter panic,
// and a record it accepts names "." or a valid host as its target.
func FuzzFormatHTTPS(f *testing.F) {
	seed := func(prio uint16, target string, params ...dnsmessage.SVCParam) []byte {
		m := dnsmessage.Message{
			Header: dnsmessage.Header{ID: 1, Response: true},
			Answers: []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example.test."), Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET},
				Body: &dnsmessage.HTTPSResource{SVCBResource: dnsmessage.SVCBResource{
					Priority: prio, Target: dnsmessage.MustNewName(target), Params: params,
				}},
			}},
		}
		b, err := m.Pack()
		if err != nil {
			f.Fatal(err)
		}
		return b
	}
	f.Add(seed(0, "cdn.example.net."))
	f.Add(seed(1, ".", dnsmessage.SVCParam{Key: dnsmessage.SVCParamALPN, Value: []byte{2, 'h', '2'}},
		dnsmessage.SVCParam{Key: dnsmessage.SVCParamPort, Value: []byte{1, 187}}))
	f.Fuzz(func(t *testing.T, msg []byte) {
		var m dnsmessage.Message
		if m.Unpack(msg) != nil {
			return
		}
		for _, rr := range m.Answers {
			h, ok := rr.Body.(*dnsmessage.HTTPSResource)
			if !ok {
				continue
			}
			v, ok := formatHTTPS(h.SVCBResource)
			if !ok {
				continue
			}
			f := strings.Fields(v)
			if len(f) < 2 || f[1] != "." && !hostNameOK(f[1]) {
				t.Errorf("accepted %q", v)
			}
		}
	})
}

// TestValidTargetLimits covers #486: validTarget's empty, length and label
// checks, besides the bad characters TestCNAMEInvalidTarget covers.
func TestValidTargetLimits(t *testing.T) {
	long := strings.Repeat("a", 63)
	for name, want := range map[string]bool{
		"":  false,
		".": false,
		long + "." + long + "." + long + "." + long + ".x": false, // 254 characters
		strings.Repeat("b", 64) + ".example.net":           false,
		"a..b":                                             false,
		"_svc.edge-1.example.net.":                         true,
		long + ".example.net":                              true,
	} {
		if got := validTarget(name); got != want {
			t.Errorf("validTarget(%q) = %v, want %v", name, got, want)
		}
	}
}

// FuzzReadDelegation (#511): no reply from a parent zone's server makes the
// delegation parser panic, and every name server host it returns is a host
// name within the DNS limits, at most maxDelegationHosts of them.
func FuzzReadDelegation(f *testing.F) {
	const id, name = 0x4243, "old.example.com"
	seed := func(section func(*dnsmessage.Builder) error, hosts ...string) {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: true})
		if err := b.StartQuestions(); err != nil {
			f.Fatal(err)
		}
		if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET}); err != nil {
			f.Fatal(err)
		}
		if err := section(&b); err != nil {
			f.Fatal(err)
		}
		for _, host := range hosts {
			h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET, TTL: 60}
			if err := b.NSResource(h, dnsmessage.NSResource{NS: dnsmessage.MustNewName(host)}); err != nil {
				f.Fatal(err)
			}
		}
		msg, err := b.Finish()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(msg)
	}
	seed((*dnsmessage.Builder).StartAuthorities, "ns1.gone.example.net.", "ns2.gone.example.net.")
	seed((*dnsmessage.Builder).StartAnswers, "ns1.example.com.")
	seed((*dnsmessage.Builder).StartAuthorities, "bad\x1b[31m.example.net.", "two words.example.net.")
	seed((*dnsmessage.Builder).StartAuthorities)
	f.Add([]byte{0x42, 0x43, 0x81, 0x83, 0, 0, 0, 0, 0, 1, 0, 0})
	f.Fuzz(func(t *testing.T, msg []byte) {
		hosts, err := readDelegation(msg, id, name)
		if err != nil {
			return
		}
		if len(hosts) > maxDelegationHosts {
			t.Errorf("%d hosts, more than the bound of %d", len(hosts), maxDelegationHosts)
		}
		for _, h := range hosts {
			if !hostNameOK(h) {
				t.Errorf("accepted name server host %q", h)
			}
		}
	})
}

// FuzzReadNSEC3Records: no reply to an NSEC3 collection query makes the
// record reader panic; it returns at most maxNSEC3PerAnswer records, and
// each record's parameters write back to data they are read from again.
func FuzzReadNSEC3Records(f *testing.F) {
	const id, zone = 7, "example.test"
	rec := func(i byte, p dnssecwire.NSEC3Params) wireNSEC3 {
		return wireNSEC3{owner: hashOf(i, 0), next: hashOf(i, 1), params: p}
	}
	salted := dnssecwire.NSEC3Params{Algorithm: 1, OptOut: true, Iterations: 12, Salt: []byte{0xaa, 0xbb}}
	f.Add(nsec3Answer(f, id, dnsmessage.RCodeNameError, zone, []wireNSEC3{rec(1, dnssecwire.Recommended)}))
	f.Add(nsec3Answer(f, id, dnsmessage.RCodeNameError, zone, []wireNSEC3{rec(1, salted), rec(2, salted), rec(3, salted), rec(4, salted)}))
	f.Add(nsec3Answer(f, id, dnsmessage.RCodeSuccess, "sub."+zone, []wireNSEC3{rec(1, dnssecwire.Recommended)}))
	f.Add([]byte{0, id, 0x81, 0x83, 0, 0, 0, 0, 0, 1, 0, 0})
	f.Fuzz(func(t *testing.T, msg []byte) {
		recs, err := readNSEC3Records(msg, id, zone)
		if err != nil {
			return
		}
		if len(recs) > maxNSEC3PerAnswer {
			t.Errorf("%d records, more than the bound of %d", len(recs), maxNSEC3PerAnswer)
		}
		for _, r := range recs {
			data := append(r.params.Append(nil), dnssecwire.HashSize)
			data = append(data, r.next[:]...)
			p, next, ok := dnssecwire.ParseNSEC3(data)
			if !ok || !dnssecwire.EqualParams(p, r.params) || p.OptOut != r.params.OptOut || next != r.next {
				t.Errorf("record %+v does not read back: %+v, %x, %v", r, p, next, ok)
			}
		}
	})
}
