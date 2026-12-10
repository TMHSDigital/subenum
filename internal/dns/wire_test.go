package dns

import (
	"encoding/hex"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// TestQueryBuildersUnchanged pins the four query builders to the bytes
// they produced before buildQuery replaced their bodies (#507): the
// resolver's raw lookup, the denial probe and NSEC walk, the delegation
// check and the zone transfer.
func TestQueryBuildersUnchanged(t *testing.T) {
	recursive, err1 := recursiveQuery(0x1234, dnsmessage.MustNewName("www.example.com."), dnsmessage.TypeCNAME)
	denial, err2 := denialQuery(0x1234, "x.example.com.")
	delegation, err3 := delegationQuery(0x1234, "sub.example.com.")
	axfr, err4 := axfrQuery(0x1234, "example.com")
	for _, err := range []error{err1, err2, err3, err4} {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		got  []byte
		want string
	}{
		{"recursive", recursive, "12340100000100000000000103777777076578616d706c6503636f6d000005000100002904d0000000000000"},
		{"denial", denial, "1234000000010000000000010178076578616d706c6503636f6d00000100010000291000000080000000"},
		{"delegation", delegation, "12340000000100000000000003737562076578616d706c6503636f6d0000020001"},
		{"axfr", axfr, "001d123400000001000000000000076578616d706c6503636f6d0000fc0001"},
	} {
		if got := hex.EncodeToString(tc.got); got != tc.want {
			t.Errorf("%s query:\n got %s\nwant %s", tc.name, got, tc.want)
		}
	}
}

// TestStartReply covers #507: the shared preamble keeps each caller's
// error text for a reply to another query.
func TestStartReply(t *testing.T) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, Response: true})
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if _, h, err := startReply(msg, 7, "zone transfer"); err != nil || h.ID != 7 {
		t.Errorf("matching reply: %v", err)
	}
	if _, _, err := startReply(msg, 8, "zone transfer"); err == nil || err.Error() != "zone transfer: unexpected message" {
		t.Errorf("other ID: %v", err)
	}
	if _, _, err := startReply(msg, 8, ""); err == nil || err.Error() != "unexpected message" {
		t.Errorf("bare: %v", err)
	}
}
