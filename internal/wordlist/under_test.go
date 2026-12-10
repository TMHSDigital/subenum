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
}
