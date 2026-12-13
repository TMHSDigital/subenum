package diff

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestReadStreams covers #580: Read gives what Parse of the whole file
// gave, in every format, with records only when they are asked for.
func TestReadStreams(t *testing.T) {
	names := []string{"a.example.com", "b.example.com"}
	for format, data := range map[string]string{
		"json":  "\xef\xbb\xbf \n[{\"subdomain\":\"A.example.com\",\"records\":[{\"type\":\"A\",\"value\":\"192.0.2.1\"}],\"first_seen\":\"2025-01-01T00:00:00Z\"},\n{\"subdomain\":\"b.example.com\",\"records\":[]}]\n\n",
		"jsonl": "{\"subdomain\":\"a.example.com\",\"records\":[{\"type\":\"A\",\"value\":\"192.0.2.1\"}],\"first_seen\":\"2025-01-01T00:00:00Z\"}\r\n{\"subdomain\":\"b.example.com\",\"records\":[]}\r\n{\"type\":\"summary\"}\r\n",
		"csv":   "  subdomain,type,value,sources,first_seen,last_seen\na.example.com,A,192.0.2.1,wordlist,2025-01-01T00:00:00Z,\nb.example.com,,,wordlist,,\n  \n",
	} {
		t.Run(format, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "results."+format)
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, records := range []bool{false, true} {
				b, err := LoadWith(path, ParseOptions{Records: records})
				if err != nil {
					t.Fatalf("records %v: %v", records, err)
				}
				if got := slices.Sorted(maps.Keys(b.Names)); !slices.Equal(got, names) || !b.HasRecords {
					t.Errorf("records %v: names %v, has records %v; want %v", records, got, b.HasRecords, names)
				}
				if b.FirstSeen["a.example.com"] != "2025-01-01T00:00:00Z" {
					t.Errorf("records %v: first_seen %v", records, b.FirstSeen)
				}
				if want := map[bool]int{false: 0, true: 1}[records]; len(b.Records) != want {
					t.Errorf("records %v: %d names with records, want %d", records, len(b.Records), want)
				}
			}
			whole, err := Parse([]byte(data))
			if err != nil || len(whole.Records["a.example.com"]) != 1 {
				t.Errorf("Parse: %v, %v", whole.Records, err)
			}
		})
	}
}

// TestReadRefusesTrailingJSON: a JSON array read element by element is
// still refused when something follows it, as json.Unmarshal of the whole
// file refused it.
func TestReadRefusesTrailingJSON(t *testing.T) {
	for _, data := range []string{`[{"subdomain":"a.example.com"}] x`, `[{"subdomain":"a.example.com"}][]`, `[{"subdomain":"a.example.com"}`, `[1]`} {
		if _, err := Parse([]byte(data)); err == nil {
			t.Errorf("Parse(%q) succeeded", data)
		}
	}
	// The error does not repeat what follows the array.
	_, err := Parse([]byte(`[{"subdomain":"a.example.com"}] "first line\nsecond line"`))
	if err == nil || strings.Contains(err.Error(), "line") {
		t.Errorf("Parse with a trailing string: error %v, want one that does not repeat it", err)
	}
}

// TestReadLongLine: a text or JSONL line is read whole however long it is.
func TestReadLongLine(t *testing.T) {
	long := strings.Repeat("x", 200<<10)
	data := fmt.Sprintf("{\"subdomain\":\"a.example.com\",\"records\":[{\"type\":\"TXT\",\"value\":%q}]}\nb.example.com\n", long)
	b, err := Read(strings.NewReader(data), ParseOptions{Records: true})
	if err != nil || len(b.Names) != 2 || b.Records["a.example.com"][0].Value != long {
		t.Errorf("long line: %d names, %v", len(b.Names), err)
	}
}

// BenchmarkLoad reads a 100k-name JSONL baseline, as -diff does without
// -diff-records and with it (#580).
func BenchmarkLoad(b *testing.B) {
	path := filepath.Join(b.TempDir(), "results.jsonl")
	var sb strings.Builder
	for i := range 100_000 {
		fmt.Fprintf(&sb, `{"subdomain":"w%d.example.com","records":[{"type":"A","value":"192.0.2.1"},{"type":"AAAA","value":"2001:db8::1"}],"sources":["wordlist"],"first_seen":"2026-11-01T00:00:00Z","last_seen":"2026-12-01T00:00:00Z"}`+"\n", i)
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0o600); err != nil {
		b.Fatal(err)
	}
	for _, records := range []bool{false, true} {
		b.Run(fmt.Sprintf("records=%v", records), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := LoadWith(path, ParseOptions{Records: records}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
