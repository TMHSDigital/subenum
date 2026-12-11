package dns

import (
	"encoding/base32"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dnssecwire"
)

// TestReadNSEC3RecordsSkipsMalformed covers #554: in an answer's authority
// section, other record types, an owner that is not a hash and NSEC3 data
// that cannot be read are skipped, and the good record is returned.
func TestReadNSEC3RecordsSkipsMalformed(t *testing.T) {
	var owner, next [dnssecwire.HashSize]byte
	owner[0], next[0] = 1, 2
	label := strings.ToLower(base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString(owner[:]))
	good := append(dnssecwire.Recommended.Append(nil), dnssecwire.HashSize)
	good = append(good, next[:]...)

	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, Response: true, RCode: dnsmessage.RCodeNameError})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("x.example.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	_ = b.StartAuthorities()
	add := func(name string, typ dnsmessage.Type, data []byte) {
		t.Helper()
		h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}
		if err := b.UnknownResource(h, dnsmessage.UnknownResource{Type: typ, Data: data}); err != nil {
			t.Fatal(err)
		}
	}
	add("example.test.", dnsmessage.Type(46), []byte{0, 1, 2}) // an RRSIG
	add("not-a-hash.example.test.", typeNSEC3, good)
	add(label+".example.test.", typeNSEC3, good[:6]) // cut short
	add(label+".example.test.", typeNSEC3, good)
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	recs, err := readNSEC3Records(msg, 7, "example.test")
	if err != nil || len(recs) != 1 || recs[0].owner != owner || recs[0].next != next {
		t.Fatalf("readNSEC3Records = %+v, %v; want the one good record", recs, err)
	}
}
