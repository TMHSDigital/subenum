package wordlist

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// TestIndex covers #519: Has finds every entry, a duplicate included, and
// nothing else, across a table that needs more than the minimum size; a nil
// or empty Index holds nothing.
func TestIndex(t *testing.T) {
	entries := make([]string, 0, 5000)
	for i := range 5000 {
		entries = append(entries, "e"+strconv.Itoa(i))
	}
	entries = append(entries, "e7")
	ix := NewIndex(entries)
	for _, e := range entries {
		if !ix.Has(e) {
			t.Fatalf("Has(%q) = false", e)
		}
	}
	for _, e := range []string{"", "e5000", "x", "e-1"} {
		if ix.Has(e) {
			t.Errorf("Has(%q) = true", e)
		}
	}
	var none *Index
	if none.Has("e1") || NewIndex(nil).Has("") {
		t.Error("a nil or empty Index has an entry")
	}
}

// TestNotIn covers #321: the names missing from entries, in order, once each.
func TestNotIn(t *testing.T) {
	for _, tc := range []struct {
		names, entries, want []string
	}{
		{[]string{"api", "www", "dev", "api"}, []string{"www", "mail"}, []string{"api", "dev"}},
		{[]string{"www"}, []string{"www", "mail"}, nil},
		{nil, []string{"www"}, nil},
		{[]string{"b", "a"}, nil, []string{"b", "a"}},
	} {
		if got := NotIn(tc.names, tc.entries); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("NotIn(%v, %v) = %v, want %v", tc.names, tc.entries, got, tc.want)
		}
	}
}

func TestSanitizeLine(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"api", "api"},
		{"  api  ", "api"},
		{"\tmail\t", "mail"},
		{"", ""},
		{"   ", ""},
		{"\t\r\n", ""},
		{"www", "www"},
	}

	for _, tt := range tests {
		got := SanitizeLine(tt.in)
		if got != tt.want {
			t.Errorf("SanitizeLine(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestLoadWordlist(t *testing.T) {
	content := "api\nwww\n  mail  \napi\n\n  \nwww\nftp\n"
	tmp, err := os.CreateTemp("", "wordlist-test-*.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.WriteString(content); err != nil {
		t.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatal(err)
	}

	entries, dupes, skipped, err := LoadWordlist(tmp.Name(), "example.com")
	if err != nil {
		t.Fatalf("LoadWordlist returned error: %v", err)
	}

	want := []string{"api", "www", "mail", "ftp"}
	if len(entries) != len(want) {
		t.Fatalf("got %d entries, want %d", len(entries), len(want))
	}
	for i, w := range want {
		if entries[i] != w {
			t.Errorf("entry[%d] = %q, want %q", i, entries[i], w)
		}
	}
	if dupes != 2 {
		t.Errorf("got %d duplicates, want 2", dupes)
	}
	if skipped != 0 {
		t.Errorf("got %d skipped, want 0", skipped)
	}
}

func TestLoadWordlistFileNotFound(t *testing.T) {
	_, _, _, err := LoadWordlist("/nonexistent/path/wordlist.txt", "example.com")
	if err == nil {
		t.Error("expected error for missing file")
	}
}

func writeTemp(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "wl.txt")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestLoadWordlistNormalizes covers #33: comments are ignored, case variants
// deduplicate, and entries that cannot form a valid name are skipped instead of
// being sent as queries.
func TestLoadWordlistNormalizes(t *testing.T) {
	p := writeTemp(t, "# comment\nWWW\nfoo bar\n*.x\nwww\n  # indented comment\n_dmarc\ndev.API\nbad-\na..b\n")
	entries, dupes, skipped, err := LoadWordlist(p, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"www", "_dmarc", "dev.api"}
	if !reflect.DeepEqual(entries, want) {
		t.Errorf("entries = %q, want %q", entries, want)
	}
	if dupes != 1 {
		t.Errorf("duplicates = %d, want 1 (www vs WWW)", dupes)
	}
	if skipped != 4 {
		t.Errorf("skipped = %d, want 4 (foo bar, *.x, bad-, a..b)", skipped)
	}
}

func TestLoadWordlistSkipsOverlongNames(t *testing.T) {
	label := strings.Repeat("a", 63)
	long := strings.Join([]string{label, label, label, label}, ".") // 255 chars on its own
	p := writeTemp(t, "ok\n"+strings.Repeat("b", 64)+"\n"+long+"\n")
	entries, _, skipped, err := LoadWordlist(p, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(entries, []string{"ok"}) || skipped != 2 {
		t.Errorf("entries = %q, skipped = %d; want [ok], 2", entries, skipped)
	}
}

// TestReadLinesStripsBOM: a UTF-8 byte order mark from a Windows editor must
// not invalidate the first entry.
func TestReadLinesStripsBOM(t *testing.T) {
	p := writeTemp(t, string([]byte{0xEF, 0xBB, 0xBF})+"www\nmail\n")
	entries, _, skipped, err := LoadWordlist(p, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(entries, []string{"www", "mail"}) || skipped != 0 {
		t.Errorf("entries = %q, skipped = %d", entries, skipped)
	}
}

// TestReadLinesDecodesUTF16 covers #586: a list saved as UTF-16 by Windows
// PowerShell 5.1's > is decoded instead of giving no valid entries.
func TestReadLinesDecodesUTF16(t *testing.T) {
	data := []byte{0xFF, 0xFE}
	for _, c := range "www\r\nmail\r\n" {
		data = append(data, byte(c), 0)
	}
	entries, _, skipped, err := LoadWordlist(writeTemp(t, string(data)), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(entries, []string{"www", "mail"}) || skipped != 0 {
		t.Errorf("entries = %q, skipped = %d", entries, skipped)
	}
}

func TestNormalize(t *testing.T) {
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{"API", "api", true},
		{" mail. ", "mail", true},
		{"_domainkey", "_domainkey", true},
		{"-lead", "", false},
		{"*", "", false},
		{"#x", "", false},
		{"", "", false},
		// Unicode entries become punycode, as targets do (#610).
		{"café", "xn--caf-dma", true},
		{"Bücher.example.de", "xn--bcher-kva.example.de", true},
		{"dev.почта", "dev.xn--80a1acny", true},
		{"a b", "", false}, // a no-break space is not a valid name
	}
	for _, tt := range tests {
		got, ok := Normalize(tt.in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("Normalize(%q) = %q, %v; want %q, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

// TestNormalizeIDN covers #610: an entry in Unicode is converted to the
// punycode form a target gets, mapped in its original case (#588), and only
// an entry IDNA refuses is invalid.
func TestNormalizeIDN(t *testing.T) {
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{"café", "xn--caf-dma", true},
		{" Bücher. ", "xn--bcher-kva", true},
		{"почта", "xn--80a1acny", true},
		{"\u0130stanbul", "xn--istanbul-o0e", true}, // İ, mapped by IDNA, not strings.ToLower
		{"dev.bücher", "dev.xn--bcher-kva", true},
		{"bücher.münchen.de", "xn--bcher-kva.xn--mnchen-3ya.de", true},
		{"café bar", "", false},
		{"-café", "", false},
		{"#café", "", false},
	}
	for _, tt := range tests {
		got, ok := Normalize(tt.in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("Normalize(%q) = %q, %v; want %q, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

// TestLoadWordlistPunycodesUnicode covers #610: a wordlist with Unicode
// entries queries them in punycode instead of skipping them, and a -hosts
// list in Unicode is matched against a punycode target.
func TestLoadWordlistPunycodesUnicode(t *testing.T) {
	entries, _, skipped, err := LoadWordlist(writeTemp(t, "www\ncafé\nbücher\n"), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"www", "xn--caf-dma", "xn--bcher-kva"}; !reflect.DeepEqual(entries, want) || skipped != 0 {
		t.Errorf("entries = %q, skipped = %d; want %q, 0", entries, skipped, want)
	}

	hosts := Prepare([]string{"bücher.münchen.de", "www.xn--mnchen-3ya.de"})
	hosts.LimitTo([]string{"xn--mnchen-3ya.de"})
	entries, _, skipped = hosts.For("xn--mnchen-3ya.de")
	if want := []string{"xn--bcher-kva", "www"}; !reflect.DeepEqual(entries, want) || skipped != 0 || hosts.Outside() != 0 {
		t.Errorf("-hosts entries = %q, skipped = %d, outside = %d; want %q, 0, 0", entries, skipped, hosts.Outside(), want)
	}
}

// TestLoadWordlistSkipsOverlongLine covers #56: a line far past the old 64 KB
// scanner limit is skipped and counted instead of failing the whole run, and
// the entries around it still load. Lines without a trailing newline and CRLF
// endings keep working.
func TestLoadWordlistSkipsOverlongLine(t *testing.T) {
	content := "api\r\n" + strings.Repeat("a", 200_000) + "\nwww"
	entries, _, skipped, err := LoadWordlist(writeTemp(t, content), "example.com")
	if err != nil {
		t.Fatalf("LoadWordlist: %v", err)
	}
	if strings.Join(entries, ",") != "api,www" {
		t.Errorf("entries = %v, want [api www]", entries)
	}
	if skipped != 1 {
		t.Errorf("skipped = %d, want 1", skipped)
	}
}
