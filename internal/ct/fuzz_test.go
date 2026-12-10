package ct

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/TMHSDigital/subenum/internal/wordlist"
)

// FuzzDecodeEntries (#511): no crt.sh answer makes the stream decoder
// panic, and every name it keeps, whether or not the answer ended well, is
// a name under the domain as a wordlist entry would be written.
func FuzzDecodeEntries(f *testing.F) {
	for _, seed := range []string{
		`[{"name_value": "www.example.com\nAPI.example.com"}, {"name_value": "*.dev.example.com"}, {"name_value": "example.com\nother.org\nexample.com.evil.net"}]`,
		`[{"name_value": "www.example.com"}, {"name_value": "api.exa`,
		`{"error": "too many requests"}`,
		`[{"name_value": "bad\u001b[2J.example.com\nline break.example.com"}]`,
		`[]`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		set := wordlist.NewUnder("example.com")
		_ = decodeEntries(json.NewDecoder(bytes.NewReader(body)), set)
		for _, name := range set.Sorted() {
			if norm, ok := wordlist.Normalize(name); !ok || norm != name || name == "" {
				t.Errorf("kept name %q, which is not a normalized name under the domain", name)
			}
		}
	})
}
