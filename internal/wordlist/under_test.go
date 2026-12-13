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

// TestUnderIDN covers #610: a host in Unicode, as a Wayback URL may give
// it, is kept in punycode, under an ASCII domain and under an IDN one.
func TestUnderIDN(t *testing.T) {
	u := NewUnder("example.com")
	u.Add("Café.example.com", false)
	if got, want := u.Sorted(), []string{"xn--caf-dma"}; !slices.Equal(got, want) {
		t.Errorf("under example.com: Sorted() = %v, want %v", got, want)
	}
	u = NewUnder("xn--mnchen-3ya.de")
	u.Add("bücher.münchen.de", false)
	u.Add("*.dev.München.de", true)
	if got, want := u.Sorted(), []string{"dev", "xn--bcher-kva"}; !slices.Equal(got, want) {
		t.Errorf("under xn--mnchen-3ya.de: Sorted() = %v, want %v", got, want)
	}
}
