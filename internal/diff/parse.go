package diff

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"math"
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

// ParseOptions says what Read keeps of a results file besides its names.
type ParseOptions struct {
	// Records keeps each name's records in Baseline.Records. Only a
	// record-by-record comparison needs them (-diff-records, subenum diff
	// -records); without it Records stays empty (#580).
	Records bool
}

// Load reads a subenum results file in any output format, records
// included; see Parse.
func Load(path string) (Baseline, error) {
	return LoadWith(path, ParseOptions{Records: true})
}

// LoadWith is Load keeping only what o asks for. The file is read as a
// stream, not into memory first (#580).
func LoadWith(path string, o ParseOptions) (Baseline, error) {
	f, err := os.Open(path)
	if err != nil {
		return Baseline{}, err
	}
	defer func() { _ = f.Close() }()
	return Read(f, o)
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
// "Found: name", -show-records lines, or -diff's +/-/~ lines), records
// included. The CLI's -diff and -seeds and wordlist-gen's -from share it
// (#423).
func Parse(data []byte) (Baseline, error) {
	return Read(bytes.NewReader(data), ParseOptions{Records: true})
}

// Read is Parse on a stream, keeping only what o asks for. It holds one
// line, JSON array element or CSV row at a time, never the whole file, so a
// baseline costs its names and not about four times the file (#580).
func Read(r io.Reader, o ParseOptions) (Baseline, error) {
	b := Baseline{Names: map[string]struct{}{}, Records: map[string][]dns.Record{}, FirstSeen: map[string]string{}, LastSeen: map[string]string{}}
	// add notes name and its records, and returns the name as kept, or ""
	// for one that is not a name. A new name is copied, so it does not keep
	// the line or row it was cut from in memory.
	add := func(name string, records ...dns.Record) string {
		name = Name(name)
		if name == "" || !plausibleName(name) {
			return ""
		}
		if _, ok := b.Names[name]; !ok {
			name = strings.Clone(name)
			b.Names[name] = struct{}{}
		}
		if o.Records {
			for _, r := range records {
				if ValidRecord(r) {
					b.Records[name] = append(b.Records[name], r)
				}
			}
		}
		return name
	}
	// seen notes the first_seen and last_seen of a name add returned.
	seen := func(name, first, last string) {
		if name != "" {
			b.noteSeen(name, first, last)
		}
	}
	// A UTF-16 file, as Windows PowerShell 5.1's > writes, would otherwise
	// give no names at all, so every name would read as added (#586).
	br := bufio.NewReaderSize(lineio.DecodeReader(r), 64<<10)
	// The format is told by what starts the file after a UTF-8 byte order
	// mark and white space.
	for first := true; ; first = false {
		c, _, err := br.ReadRune()
		if errors.Is(err, io.EOF) {
			return b, nil
		} else if err != nil {
			return Baseline{}, err
		}
		if !unicode.IsSpace(c) && (!first || c != 0xFEFF) {
			if err := br.UnreadRune(); err != nil {
				return Baseline{}, err
			}
			break
		}
	}
	head, _ := br.Peek(len("subdomain,"))

	type result struct {
		Type      string       `json:"type"`
		Subdomain string       `json:"subdomain"`
		Records   []dns.Record `json:"records"`
		FirstSeen string       `json:"first_seen"`
		LastSeen  string       `json:"last_seen"`
	}
	if bytes.HasPrefix(head, []byte("[")) {
		// One element at a time, not the whole array.
		dec := json.NewDecoder(br)
		if _, err := dec.Token(); err != nil {
			return Baseline{}, err
		}
		for dec.More() {
			var r result
			if err := dec.Decode(&r); err != nil {
				return Baseline{}, err
			}
			seen(add(r.Subdomain, r.Records...), r.FirstSeen, r.LastSeen)
		}
		if _, err := dec.Token(); err != nil {
			return Baseline{}, err
		}
		// As json.Unmarshal of the whole file would, refuse anything after
		// the array.
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			if err == nil {
				// Not the value itself, which can be long or span lines.
				err = errors.New("invalid JSON after the results array")
			}
			return Baseline{}, err
		}
		b.HasRecords = true
		return b, nil
	}
	if bytes.HasPrefix(head, []byte("subdomain,")) {
		cr := csv.NewReader(br)
		cr.ReuseRecord = true
		header, err := cr.Read()
		if err != nil {
			return Baseline{}, err
		}
		first, last := slices.Index(header, "first_seen"), slices.Index(header, "last_seen")
		cell := func(row []string, i int) string {
			if i < 0 || i >= len(row) {
				return ""
			}
			return row[i]
		}
		for {
			row, err := cr.Read()
			if errors.Is(err, io.EOF) {
				break
			}
			// A line of white space at the end of the file has one field;
			// the whole file used to be trimmed before it was read.
			if errors.Is(err, csv.ErrFieldCount) && len(row) == 1 && strings.TrimSpace(row[0]) == "" {
				continue
			}
			if err != nil {
				return Baseline{}, err
			}
			switch {
			case len(row) >= 3:
				seen(add(csvUnguard(row[0]), dns.Record{Type: row[1], Value: csvUnguard(row[2])}), cell(row, first), cell(row, last))
			case len(row) > 0:
				seen(add(csvUnguard(row[0])), cell(row, first), cell(row, last))
			}
		}
		b.HasRecords = true
		return b, nil
	}
	sc := bufio.NewScanner(br)
	sc.Buffer(make([]byte, 64<<10), math.MaxInt) // a line of any length, as before
	for sc.Scan() {
		raw := bytes.TrimSpace(sc.Bytes())
		switch {
		case len(raw) == 0 || raw[0] == '#':
			continue
		case raw[0] == '{':
			var r result
			if err := json.Unmarshal(raw, &r); err != nil {
				return Baseline{}, err
			}
			if r.Type != "summary" {
				seen(add(r.Subdomain, r.Records...), r.FirstSeen, r.LastSeen)
				b.HasRecords = true
			}
		default:
			line := string(raw)
			for _, p := range []string{"Found (SIMULATED):", "Found:", "+ ", "- ", "~ "} {
				line = strings.TrimSpace(strings.TrimPrefix(line, p))
			}
			if fields := strings.Fields(line); len(fields) > 0 {
				add(fields[0])
			}
		}
	}
	if err := sc.Err(); err != nil {
		return Baseline{}, err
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
