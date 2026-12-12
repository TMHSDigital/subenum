package diff

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/lineio"
)

// Baseline is a results file read back: its names, and the records behind
// them when the format carries records (JSON, JSONL, CSV; not text).
type Baseline struct {
	Names      map[string]struct{}
	Records    map[string][]dns.Record
	HasRecords bool
	// FirstSeen and LastSeen are each name's first_seen and last_seen, from
	// a JSON, JSONL or CSV file that carries them (#420): RFC 3339 times in
	// UTC, the earliest first_seen and the latest last_seen a name has.
	FirstSeen map[string]string
	LastSeen  map[string]string
}

// noteSeen keeps the earliest first and the latest last of name. A value
// that is not an RFC 3339 time is ignored.
func (b *Baseline) noteSeen(name, first, last string) {
	norm := func(v string) string {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(v))
		if err != nil {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	if first = norm(first); first != "" {
		if old, ok := b.FirstSeen[name]; !ok || first < old {
			b.FirstSeen[name] = first
		}
	}
	if last = norm(last); last != "" {
		if old, ok := b.LastSeen[name]; !ok || last > old {
			b.LastSeen[name] = last
		}
	}
}

// Load reads a subenum results file in any output format; see Parse.
func Load(path string) (Baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Baseline{}, err
	}
	return Parse(data)
}

// ValidRecord reports whether a record read from a baseline file can be
// compared and printed: its type is one subenum looks up, and its value is
// valid UTF-8 with no non-printable character but the space. subenum writes
// TXT values escaped (dns.EscapeTXT), so a file it wrote never fails this;
// a record that does is dropped.
func ValidRecord(r dns.Record) bool {
	if !slices.Contains(dns.Types(), r.Type) || r.Value == "" || !utf8.ValidString(r.Value) {
		return false
	}
	return !strings.ContainsFunc(r.Value, func(c rune) bool { return c != ' ' && !unicode.IsPrint(c) })
}

// csvUnguard undoes the CSV writer's formula guard (output.csvSafe): one
// leading single quote it added before a value starting with =, +, -, @, a
// tab, a carriage return or a quote. Without it a CSV baseline's guarded TXT
// value differs from the live one on every -diff-records run (#479).
func csvUnguard(v string) string {
	if len(v) >= 2 && v[0] == '\'' && strings.ContainsRune("=+-@\t\r'", rune(v[1])) {
		return v[1:]
	}
	return v
}

// Parse reads the names of a subenum results file in any output format:
// JSONL (summary lines are skipped), a JSON array, CSV, or text (bare names,
// "Found: name", -show-records lines, or -diff's +/-/~ lines). The CLI's
// -diff and -seeds and wordlist-gen's -from share it (#423).
func Parse(data []byte) (Baseline, error) {
	b := Baseline{Names: map[string]struct{}{}, Records: map[string][]dns.Record{}, FirstSeen: map[string]string{}, LastSeen: map[string]string{}}
	seen := func(name, first, last string) {
		if name = Name(name); name != "" && plausibleName(name) {
			b.noteSeen(name, first, last)
		}
	}
	add := func(name string, records ...dns.Record) {
		name = Name(name)
		if name == "" || !plausibleName(name) {
			return
		}
		b.Names[name] = struct{}{}
		for _, r := range records {
			if ValidRecord(r) {
				b.Records[name] = append(b.Records[name], r)
			}
		}
	}
	// A UTF-16 file, as Windows PowerShell 5.1's > writes, would otherwise
	// give no names at all, so every name would read as added (#586).
	text := strings.TrimPrefix(string(lineio.DecodeBytes(data)), string(rune(0xFEFF)))
	trimmed := strings.TrimSpace(text)

	type result struct {
		Type      string       `json:"type"`
		Subdomain string       `json:"subdomain"`
		Records   []dns.Record `json:"records"`
		FirstSeen string       `json:"first_seen"`
		LastSeen  string       `json:"last_seen"`
	}
	if strings.HasPrefix(trimmed, "[") {
		var results []result
		if err := json.Unmarshal([]byte(trimmed), &results); err != nil {
			return Baseline{}, err
		}
		for _, r := range results {
			add(r.Subdomain, r.Records...)
			seen(r.Subdomain, r.FirstSeen, r.LastSeen)
		}
		b.HasRecords = true
		return b, nil
	}
	if strings.HasPrefix(trimmed, "subdomain,") {
		rows, err := csv.NewReader(strings.NewReader(trimmed)).ReadAll()
		if err != nil {
			return Baseline{}, err
		}
		first, last := slices.Index(rows[0], "first_seen"), slices.Index(rows[0], "last_seen")
		cell := func(row []string, i int) string {
			if i < 0 || i >= len(row) {
				return ""
			}
			return row[i]
		}
		for _, row := range rows[1:] {
			switch {
			case len(row) >= 3:
				add(csvUnguard(row[0]), dns.Record{Type: row[1], Value: csvUnguard(row[2])})
			case len(row) > 0:
				add(csvUnguard(row[0]))
			}
			if len(row) > 0 {
				seen(csvUnguard(row[0]), cell(row, first), cell(row, last))
			}
		}
		b.HasRecords = true
		return b, nil
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
			continue
		case strings.HasPrefix(line, "{"):
			var r result
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				return Baseline{}, err
			}
			if r.Type != "summary" {
				add(r.Subdomain, r.Records...)
				seen(r.Subdomain, r.FirstSeen, r.LastSeen)
				b.HasRecords = true
			}
		default:
			for _, p := range []string{"Found (SIMULATED):", "Found:", "+ ", "- ", "~ "} {
				line = strings.TrimSpace(strings.TrimPrefix(line, p))
			}
			if fields := strings.Fields(line); len(fields) > 0 {
				add(fields[0])
			}
		}
	}
	return b, nil
}

// plausibleName rejects what no DNS host name holds: control bytes, spaces,
// and markup characters. A baseline is input the run did not produce itself,
// so such a name would otherwise reach the terminal, the -o file and the
// Action's step summary as a "removed" result.
func plausibleName(name string) bool {
	// A host name starts with a letter, a digit or an underscore (or a
	// wildcard label); anything else is not a name subenum reports.
	if c := name[0] | 0x20; name[0] != '_' && name[0] != '*' && (name[0] < '0' || name[0] > '9') && (c < 'a' || c > 'z') {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool {
		return !unicode.IsPrint(r) || unicode.IsSpace(r) || strings.ContainsRune("`|<>[](){}\\\"'", r)
	})
}
