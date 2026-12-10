package dnssecwire

import (
	"encoding/base32"
	"slices"
	"strings"
	"testing"
)

// TestHashRFC5155 checks Hash against the example zone of RFC 5155
// Appendix A: salt aabbccdd, 12 extra iterations.
func TestHashRFC5155(t *testing.T) {
	p := NSEC3Params{Algorithm: 1, Iterations: 12, Salt: []byte{0xaa, 0xbb, 0xcc, 0xdd}}
	enc := base32.HexEncoding.WithPadding(base32.NoPadding)
	for name, want := range map[string]string{
		"example":      "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
		"a.example":    "35mthgpgcu1qg68fab165klnsnk3dpvl",
		"ai.example":   "gjeqe526plbf1g8mklp59enfd789njgi",
		"ns1.example":  "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
		"NS1.Example.": "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
	} {
		h := Hash(name, p)
		if got := strings.ToLower(enc.EncodeToString(h[:])); got != want {
			t.Errorf("Hash(%q) = %s, want %s", name, got, want)
		}
	}
}

// TestParamsRoundTrip checks that Append writes what ParseNSEC3Params reads.
func TestParamsRoundTrip(t *testing.T) {
	for _, p := range []NSEC3Params{Recommended, {Algorithm: 1, OptOut: true, Iterations: 12, Salt: []byte{0xaa, 0xbb}}} {
		got, ok := ParseNSEC3Params(p.Append(nil))
		if !ok || got.Algorithm != p.Algorithm || got.OptOut != p.OptOut || got.Iterations != p.Iterations || !slices.Equal(got.Salt, p.Salt) {
			t.Errorf("round trip of %+v: %+v, %v", p, got, ok)
		}
	}
	if got := Recommended.Append(nil); !slices.Equal(got, []byte{1, 0, 0, 0, 0}) {
		t.Errorf("Recommended.Append = %v", got)
	}
}

// TestNames checks AppendName, ReadName and CanonicalCompare.
func TestNames(t *testing.T) {
	wire, err := AppendName(nil, "WWW.example.")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ReadName(wire); err != nil || got != "www.example" {
		t.Errorf("ReadName(AppendName) = %q, %v", got, err)
	}
	if root, _ := AppendName(nil, ""); !slices.Equal(root, []byte{0}) {
		t.Errorf("root = %v", root)
	}
	for _, bad := range []string{"a..b", strings.Repeat("x", 64) + ".example"} {
		if _, err := AppendName(nil, bad); err == nil {
			t.Errorf("AppendName(%q) accepted", bad)
		}
	}
	for _, bad := range [][]byte{{3, 'a', 'b'}, {1, '.', 0}, {}} {
		if _, err := ReadName(bad); err == nil {
			t.Errorf("ReadName(%v) accepted", bad)
		}
	}
	names := []string{"z.example", "example", "a.example", "yljkjljk.a.example", "*.z.example", "zabc.a.example", ""}
	slices.SortFunc(names, CanonicalCompare)
	want := []string{"", "example", "a.example", "yljkjljk.a.example", "zabc.a.example", "z.example", "*.z.example"}
	if !slices.Equal(names, want) {
		t.Errorf("canonical order %v, want %v", names, want)
	}
}
