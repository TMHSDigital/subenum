package wordlist

import (
	"slices"
	"testing"
)

// TestUnder covers #521: names come out relative, normalized, deduplicated
// and sorted; the domain itself, names outside it and invalid ones are
// dropped; a wildcard gives its parent only when asked to.
func TestUnder(t *testing.T) {
	u := NewUnder("Example.COM.")
	for _, n := range []string{"WWW.example.com.", " api.example.com ", "www.example.com", "example.com", "other.org", "example.com.evil.net", "bad name.example.com"} {
		u.Add(n, false)
	}
	u.Add("*.dev.example.com", true)
	u.Add("*.ops.example.com", false)
	if got, want := u.Sorted(), []string{"api", "dev", "www"}; !slices.Equal(got, want) || u.Len() != 3 {
		t.Errorf("Sorted() = %v (len %d), want %v", got, u.Len(), want)
	}

	// A host in Unicode is kept in punycode, under an IDN target too (#610).
	idn := NewUnder("xn--mnchen-3ya.de")
	idn.Add("Bücher.München.de", false)
	idn.Add("shop.xn--mnchen-3ya.de", false)
	if got, want := idn.Sorted(), []string{"shop", "xn--bcher-kva"}; !slices.Equal(got, want) {
		t.Errorf("IDN Sorted() = %v, want %v", got, want)
	}
}
