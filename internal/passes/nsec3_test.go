package passes

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/dnssecwire"
)

// TestNSEC3MatchesStopsWhenCanceled: matching the candidates against the
// chain looks at the context as it goes, so Ctrl-C ends it before every
// candidate is hashed; -permute is then not narrowed.
func TestNSEC3MatchesStopsWhenCanceled(t *testing.T) {
	p := dnssecwire.NSEC3Params{Algorithm: 1, Iterations: 3, Salt: []byte{0xaa}}
	chain := &dns.NSEC3Chain{Params: p, Complete: true, Hashes: [][dnssecwire.HashSize]byte{dnssecwire.Hash("www.example.test", p)}}
	names := make([]string, 3*matchCheckEvery)
	for i := range names {
		names[i] = fmt.Sprintf("n%d", i)
	}
	names[len(names)-1] = "www"
	first, matched, checked := NSEC3Matches(context.Background(), "example.test", names[:10], names[10:], chain, nil)
	if checked != len(names) || !slices.Equal(first, []int{len(names) - 1}) || !slices.Equal(matched, []string{"www"}) {
		t.Fatalf("matched %v %v after %d", first, matched, checked)
	}
	if kept, ok := NSEC3Narrow(context.Background(), "example.test", names, chain); !ok || !slices.Equal(kept, []string{"www"}) {
		t.Errorf("NSEC3Narrow = %v, %v", kept, ok)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if first, _, checked := NSEC3Matches(ctx, "example.test", names, nil, chain, nil); checked != 0 || len(first) != 0 {
		t.Errorf("canceled: checked %d, matched %v", checked, first)
	}
	if kept, ok := NSEC3Narrow(ctx, "example.test", names, chain); ok || len(kept) != len(names) {
		t.Errorf("canceled: NSEC3Narrow narrowed to %d, %v", len(kept), ok)
	}
}
