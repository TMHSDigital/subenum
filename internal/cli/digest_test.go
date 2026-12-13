package cli

import (
	"testing"

	"github.com/TMHSDigital/subenum/internal/checkpoint"
)

// TestSessionDigestHashesAListOnce covers #544: the wordlist digest is
// computed once for a list held in the same place, which every -dL target
// usually gets, and again for any other list.
func TestSessionDigestHashesAListOnce(t *testing.T) {
	var s session
	words := []string{"www", "api", "mail"}
	want := checkpoint.EntryDigest(words)
	if got := s.digest(words); got != want {
		t.Fatalf("digest %s, want %s", got, want)
	}
	// The same slice again is answered from the cache: a changed entry does
	// not change it, which shows the entries were not read again.
	cached := s.lastDigest
	words[1] = "changed"
	if got := s.digest(words); got != want || s.lastDigest != cached {
		t.Errorf("the same list was hashed again: %s", got)
	}
	// Another list, though as long, has its own digest.
	other := []string{"www", "api", "smtp"}
	if got := s.digest(other); got != checkpoint.EntryDigest(other) || got == want {
		t.Errorf("another list of the same length got the cached digest: %s", got)
	}
	// A shorter view of the same list is another list.
	if got := s.digest(other[:2]); got != checkpoint.EntryDigest(other[:2]) {
		t.Errorf("a shorter view of a list got digest %s, want %s", got, checkpoint.EntryDigest(other[:2]))
	}
	if got := s.digest(nil); got != checkpoint.EntryDigest(nil) {
		t.Errorf("no entries: digest %s, want %s", got, checkpoint.EntryDigest(nil))
	}
}
