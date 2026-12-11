package dns

import (
	"context"
	"encoding/base32"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dnssecwire"
)

// TestCollectNSEC3OptOutOnAnyRecord covers #559: a chain where only one
// record has the opt-out flag is reported as using opt-out, so -permute is
// not narrowed to the names in it.
func TestCollectNSEC3OptOutOnAnyRecord(t *testing.T) {
	const zone = "example.test"
	var ring [][dnssecwire.HashSize]byte
	for _, n := range []string{zone, "www." + zone, "ns1." + zone} {
		ring = append(ring, dnssecwire.Hash(n, dnssecwire.Recommended))
	}
	slices.SortFunc(ring, compareHash)
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RCode: dnsmessage.RCodeNameError})
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAuthorities()
			for i, owner := range ring {
				params := dnssecwire.Recommended
				params.OptOut = i == 1 // only the middle span skips unsigned delegations
				next := ring[(i+1)%len(ring)]
				data := append(append(params.Append(nil), dnssecwire.HashSize), next[:]...)
				label := strings.ToLower(base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString(owner[:]))
				_ = b.UnknownResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(label + "." + zone + "."), Type: typeNSEC3, Class: dnsmessage.ClassINET},
					dnsmessage.UnknownResource{Type: typeNSEC3, Data: data})
			}
			if out, err := b.Finish(); err == nil {
				_, _ = pc.WriteTo(out, addr)
			}
		}
	}()
	chain := CollectNSEC3(context.Background(), pc.LocalAddr().String(), zone, dnssecwire.Recommended, CollectOptions{Timeout: 2 * time.Second, MaxQueries: 50})
	if !chain.Complete || !chain.Params.OptOut {
		t.Fatalf("complete %v, opt-out %v; want a complete chain reported as opt-out", chain.Complete, chain.Params.OptOut)
	}
}
