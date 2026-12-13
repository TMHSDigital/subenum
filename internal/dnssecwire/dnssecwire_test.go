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

// TestParseNSEC3 checks that an NSEC3 record's data is read only when its
// next hash is exactly HashSize bytes and all there.
func TestParseNSEC3(t *testing.T) {
	p := NSEC3Params{Algorithm: 1, Iterations: 3, Salt: []byte{0xaa}}
	var next [HashSize]byte
	next[0] = 9
	data := func(length byte, hash []byte) []byte {
		return append(append(p.Append(nil), length), hash...)
	}
	got, gotNext, ok := ParseNSEC3(data(HashSize, next[:]))
	if !ok || !EqualParams(got, p) || gotNext != next {
		t.Fatalf("ParseNSEC3 of a good record = %+v, %x, %v", got, gotNext, ok)
	}
	for name, d := range map[string][]byte{
		"length 19":          data(HashSize-1, next[:HashSize-1]),
		"length 21":          data(HashSize+1, append(next[:], 0)),
		"hash cut short":     data(HashSize, next[:HashSize-1]),
		"no hash length":     p.Append(nil),
		"salt past the end":  {1, 0, 0, 0, 8, 0xaa},
		"shorter than flags": {1, 0},
	} {
		if _, _, ok := ParseNSEC3(d); ok {
			t.Errorf("%s: read", name)
		}
	}
}

// TestOwnerHash checks reading the hash an NSEC3 owner name spells.
func TestOwnerHash(t *testing.T) {
	var h [HashSize]byte
	h[0], h[HashSize-1] = 0xab, 0xcd
	label := base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString(h[:])
	for owner, want := range map[string]bool{
		label + ".example.test":                  true,
		strings.ToLower(label) + ".example.test": true,
		label[:31] + ".example.test":             false, // 19 bytes and a bit
		label[:31] + "z.example.test":            false, // z is not base32hex
		"":                                       false,
	} {
		got, ok := OwnerHash(owner)
		if ok != want || ok && got != h {
			t.Errorf("OwnerHash(%q) = %x, %v; want %v", owner, got, ok, want)
		}
	}
}

// TestEqualParams: two parameters hash alike when algorithm, iterations
// and salt agree, whatever their opt-out flags.
func TestEqualParams(t *testing.T) {
	p := NSEC3Params{Algorithm: 1, Iterations: 5, Salt: []byte{1, 2}}
	q := p
	q.OptOut = true
	if !EqualParams(p, q) {
		t.Error("opt-out made the parameters differ")
	}
	for _, o := range []NSEC3Params{
		{Algorithm: 2, Iterations: 5, Salt: []byte{1, 2}},
		{Algorithm: 1, Iterations: 6, Salt: []byte{1, 2}},
		{Algorithm: 1, Iterations: 5, Salt: []byte{1, 3}},
		{Algorithm: 1, Iterations: 5},
	} {
		if EqualParams(p, o) {
			t.Errorf("%+v equals %+v", o, p)
		}
	}
}

// TestHashBlocks checks the SHA-1 blocks a hash costs: one block holds up
// to 55 bytes of message, and every iteration hashes the last hash and the
// salt again.
func TestHashBlocks(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    NSEC3Params
		want int
	}{
		{"example", Recommended, 1}, // 9 bytes
		{"example.", NSEC3Params{Iterations: 12, Salt: make([]byte, 4)}, 13}, // 13 + 12 x 24 bytes
		{strings.Repeat("a", 60) + ".example", Recommended, 2},               // 70 bytes
		{"example", NSEC3Params{Iterations: 100, Salt: make([]byte, 32)}, 101},
		{"example", NSEC3Params{Iterations: 100, Salt: make([]byte, 36)}, 201}, // 56-byte iterations
		{"example", NSEC3Params{Iterations: 100, Salt: make([]byte, 255)}, 505},
		{".", Recommended, 1},
	} {
		if got := HashBlocks(tc.name, tc.p); got != tc.want {
			t.Errorf("HashBlocks(%q, %d iterations, %d-byte salt) = %d, want %d", tc.name, tc.p.Iterations, len(tc.p.Salt), got, tc.want)
		}
	}
}
