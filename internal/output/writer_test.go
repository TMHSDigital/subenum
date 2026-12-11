package output

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// found is a plain engine result, as the CLI writes it.
func found(name string, records []dns.Record) Result {
	return Result{Result: scan.Result{Subdomain: name, Records: records}}
}

// TestResultJSONFieldOrder pins the JSON and JSONL field names and order now
// that the engine's scan.Result is embedded (#162).
func TestResultJSONFieldOrder(t *testing.T) {
	recs := []dns.Record{{Type: "CNAME", Value: "x.example.net"}}
	res := Result{
		Result:          scan.Result{Subdomain: "a.example.com", Records: recs, Simulated: true, Takeover: "dangling"},
		Change:          "changed",
		PreviousRecords: recs,
		Permutation:     true,
	}
	got, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"subdomain":"a.example.com","records":[{"type":"CNAME","value":"x.example.net"}],"simulated":true,` +
		`"takeover_candidate":"dangling","change":"changed","previous_records":[{"type":"CNAME","value":"x.example.net"}],"permutation":true}`
	if string(got) != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// captureStdout redirects os.Stdout for the duration of fn and returns what was
// written. Used to assert on the streaming text output the Writer prints there.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	fn()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = orig
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestWriterSimulateTextPrefix(t *testing.T) {
	w := New(nil, true, FormatText)
	out := captureStdout(t, func() {
		w.Emit(found("www.example.com", []dns.Record{{Type: "A", Value: "1.2.3.4"}}))
	})
	if !strings.Contains(out, "Found (SIMULATED): www.example.com") {
		t.Errorf("expected simulated prefix on stdout, got %q", out)
	}

	wLive := New(nil, false, FormatText)
	outLive := captureStdout(t, func() {
		wLive.Emit(found("www.example.com", []dns.Record{{Type: "A", Value: "1.2.3.4"}}))
	})
	if strings.Contains(outLive, "SIMULATED") {
		t.Errorf("live mode must not tag results as simulated, got %q", outLive)
	}
}

func TestNewFileWriterSkipsStdout(t *testing.T) {
	tmp, err := os.CreateTemp("", "output-fileonly-*.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()

	bw := bufio.NewWriter(tmp)
	w := NewFile(bw, false, FormatText)

	out := captureStdout(t, func() {
		w.Emit(found("www.example.com", []dns.Record{{Type: "A", Value: "1.2.3.4"}}))
		if err := w.Finish(); err != nil {
			t.Fatalf("Finish: %v", err)
		}
	})
	if out != "" {
		t.Errorf("file-only writer must not write to stdout, got %q", out)
	}

	if err := bw.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(tmp.Name())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "www.example.com") {
		t.Errorf("expected file to contain the result, got:\n%s", content)
	}
}

// TestWriterCSVStdoutStreams covers #319: a CSV row reaches stdout when its
// result is emitted, before Finish, as text, JSON and JSONL rows do.
func TestWriterCSVStdoutStreams(t *testing.T) {
	var out bytes.Buffer
	w := New(nil, false, FormatCSV)
	w.SetStdout(&out)
	w.Emit(found("www.example.com", []dns.Record{{Type: "A", Value: "192.0.2.1"}}))
	if got, want := out.String(), "subdomain,type,value\nwww.example.com,A,192.0.2.1\n"; got != want {
		t.Fatalf("stdout before Finish = %q, want %q", got, want)
	}
	w.Emit(found("api.example.com", []dns.Record{{Type: "A", Value: "192.0.2.2"}}))
	if !strings.HasSuffix(out.String(), "api.example.com,A,192.0.2.2\n") {
		t.Fatalf("second row not written before Finish: %q", out.String())
	}
	if err := w.Finish(); err != nil {
		t.Fatal(err)
	}
}

// TestWriterCSVHeaderWithoutResults covers #517: a run that finishes with
// no results still writes the CSV header, to stdout and to a file, as
// -format json writes an empty array.
func TestWriterCSVHeaderWithoutResults(t *testing.T) {
	var out bytes.Buffer
	w := New(nil, false, FormatCSV)
	w.SetStdout(&out)
	if err := w.Finish(); err != nil {
		t.Fatal(err)
	}
	if got, want := out.String(), "subdomain,type,value\n"; got != want {
		t.Errorf("stdout of a run with no results = %q, want %q", got, want)
	}

	var file bytes.Buffer
	bw := bufio.NewWriter(&file)
	fw := NewFile(bw, false, FormatCSV)
	fw.SetSourcesColumn(true)
	if err := fw.Finish(); err != nil {
		t.Fatal(err)
	}
	if got, want := file.String(), "subdomain,type,value,sources\n"; got != want {
		t.Errorf("file of a run with no results = %q, want %q", got, want)
	}
}

// TestWriterCSVFormulaValues checks that a record value a spreadsheet would
// read as a formula is written with a leading single quote.
func TestWriterCSVFormulaValues(t *testing.T) {
	var out bytes.Buffer
	w := New(nil, false, FormatCSV)
	w.SetStdout(&out)
	w.Emit(found("www.example.com", []dns.Record{
		{Type: "TXT", Value: "=1+1"},
		{Type: "TXT", Value: "@SUM(A1)"},
		{Type: "TXT", Value: "-2"},
		{Type: "TXT", Value: "v=spf1 -all"},
	}))
	if err := w.Finish(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"TXT,'=1+1\n", "TXT,'@SUM(A1)\n", "TXT,'-2\n", "TXT,v=spf1 -all\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("CSV %q lacks %q", out.String(), want)
		}
	}
}

// TestWriterCSVNameCell checks that the subdomain cell gets the same
// leading-character guard as the value cell.
func TestWriterCSVNameCell(t *testing.T) {
	var out bytes.Buffer
	w := New(nil, false, FormatCSV)
	w.SetStdout(&out)
	w.Emit(found("=1+1", nil))
	w.Emit(found("www.example.com", nil))
	if err := w.Finish(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "\n'=1+1,") || !strings.Contains(out.String(), "\nwww.example.com,") {
		t.Errorf("CSV:\n%s", out.String())
	}
}

func TestWriterCSVEmptyRecords(t *testing.T) {
	tmp, err := os.CreateTemp("", "output-csv-empty-*.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()

	bw := bufio.NewWriter(tmp)
	w := New(bw, false, FormatCSV)
	// A resolved domain with no records still gets one row with empty fields.
	// Finish runs inside the capture so the header and rows are all flushed.
	out := captureStdout(t, func() {
		w.Emit(found("www.example.com", nil))
		if err := w.Finish(); err != nil {
			t.Fatalf("Finish: %v", err)
		}
	})
	if err := bw.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatal(err)
	}

	content, err := os.ReadFile(tmp.Name())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "www.example.com,,") {
		t.Errorf("expected empty-record fallback row in file, got:\n%s", content)
	}
	if !strings.Contains(out, "www.example.com,,") {
		t.Errorf("expected empty-record fallback row on stdout, got:\n%s", out)
	}
}

func TestParseFormat(t *testing.T) {
	cases := map[string]Format{
		"":     FormatText,
		"text": FormatText,
		"JSON": FormatJSON,
		"csv":  FormatCSV,
	}
	for in, want := range cases {
		got, err := ParseFormat(in)
		if err != nil {
			t.Errorf("ParseFormat(%q) error: %v", in, err)
		}
		if got != want {
			t.Errorf("ParseFormat(%q) = %v, want %v", in, got, want)
		}
	}
	if _, err := ParseFormat("yaml"); err == nil {
		t.Error("expected error for invalid format")
	}
}

// TestFormatNamesAndExtensions covers #520: each format's name parses back
// to it and its extension names it, every name ParseFormat takes is in
// FormatNames, and FormatForExt knows the alias and ignores case.
func TestFormatNamesAndExtensions(t *testing.T) {
	for _, f := range []Format{FormatText, FormatJSON, FormatJSONL, FormatCSV} {
		if got, err := ParseFormat(f.String()); err != nil || got != f {
			t.Errorf("ParseFormat(%q) = %v, %v; want %v", f.String(), got, err, f)
		}
		if got, ok := FormatForExt("out" + f.Ext()); !ok || got != f {
			t.Errorf("FormatForExt(out%s) = %v, %v; want %v", f.Ext(), got, ok, f)
		}
	}
	for _, name := range FormatNames() {
		if _, err := ParseFormat(name); err != nil {
			t.Errorf("FormatNames has %q, which ParseFormat refuses: %v", name, err)
		}
	}
	for path, want := range map[string]Format{"a.NDJSON": FormatJSONL, "dir.json/a.CSV": FormatCSV, "a.TXT": FormatText} {
		if got, ok := FormatForExt(path); !ok || got != want {
			t.Errorf("FormatForExt(%q) = %v, %v; want %v", path, got, ok, want)
		}
	}
	for _, path := range []string{"a", "a.yaml", "a.json.bak"} {
		if _, ok := FormatForExt(path); ok {
			t.Errorf("FormatForExt(%q) names a format", path)
		}
	}
}

func TestWriterResultText(t *testing.T) {
	tmp, err := os.CreateTemp("", "output-test-*.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()

	bw := bufio.NewWriter(tmp)
	w := New(bw, false, FormatText)

	domains := []string{"www.example.com", "api.example.com", "mail.example.com"}
	for _, d := range domains {
		w.Emit(found(d, []dns.Record{{Type: "A", Value: "1.2.3.4"}}))
	}
	if err := w.Finish(); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if err := bw.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatal(err)
	}

	content, err := os.ReadFile(tmp.Name())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range domains {
		if !strings.Contains(string(content), d) {
			t.Errorf("expected output file to contain %q\nGot:\n%s", d, content)
		}
	}
}

func TestWriterResultJSONFile(t *testing.T) {
	tmp, err := os.CreateTemp("", "output-json-*.json")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()

	bw := bufio.NewWriter(tmp)
	w := New(bw, false, FormatJSON)
	w.Emit(found("www.example.com", []dns.Record{{Type: "A", Value: "93.184.216.34"}}))
	w.Emit(found("ipv6.example.com", []dns.Record{{Type: "AAAA", Value: "2606:2800:220:1::1"}}))
	if err := w.Finish(); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if err := bw.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatal(err)
	}

	content, err := os.ReadFile(tmp.Name())
	if err != nil {
		t.Fatal(err)
	}

	var results []Result
	if err := json.Unmarshal(content, &results); err != nil {
		t.Fatalf("output is not valid JSON array: %v\nGot:\n%s", err, content)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	if results[0].Subdomain != "www.example.com" || results[0].Records[0].Type != "A" {
		t.Errorf("unexpected first result: %+v", results[0])
	}
}

// TestWriterJSONStreamsSameBytes covers #181: the streamed -format json
// array is byte for byte what encoding every result at once produced.
func TestWriterJSONStreamsSameBytes(t *testing.T) {
	results := []Result{
		{Result: scan.Result{Subdomain: "www.example.com", Records: []dns.Record{{Type: "A", Value: "192.0.2.1"}, {Type: "AAAA", Value: "2001:db8::1"}}}},
		{Result: scan.Result{Subdomain: "blog.example.com", Records: []dns.Record{{Type: "CNAME", Value: "ghost.example.net"}}, Takeover: "dangling"}},
		{Result: scan.Result{Subdomain: "old.example.com"}, Change: "removed"},
	}
	for _, n := range []int{0, 1, len(results)} {
		var buf bytes.Buffer
		bw := bufio.NewWriter(&buf)
		w := NewFile(bw, false, FormatJSON)
		for _, r := range results[:n] {
			w.Emit(r)
		}
		if w.Started() != (n > 0) {
			t.Errorf("%d results: Started = %v", n, w.Started())
		}
		if err := w.Finish(); err != nil {
			t.Fatal(err)
		}
		want := results[:n]
		if n == 0 {
			want = []Result{}
		}
		golden, err := json.MarshalIndent(want, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if got := buf.String(); got != string(golden)+"\n" {
			t.Errorf("%d results:\ngot  %q\nwant %q", n, got, string(golden)+"\n")
		}
	}
}

// TestWriterJSONFinishGatesOutput locks in the contract main.run relies on:
// structured output is emitted only by Finish, so skipping Finish on an error
// path produces no spurious empty JSON array.
func TestWriterJSONFinishGatesOutput(t *testing.T) {
	// Error path: results buffered (or none) but Finish never called.
	noFinish, err := os.CreateTemp("", "output-json-nofinish-*.json")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(noFinish.Name()) }()

	bw := bufio.NewWriter(noFinish)
	_ = New(bw, false, FormatJSON)
	if err := bw.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := noFinish.Close(); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(noFinish.Name())
	if err != nil {
		t.Fatal(err)
	}
	if len(content) != 0 {
		t.Errorf("expected no structured output without Finish, got:\n%s", content)
	}

	// Success path: Finish with zero results emits an empty JSON array.
	withFinish, err := os.CreateTemp("", "output-json-finish-*.json")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(withFinish.Name()) }()

	bw2 := bufio.NewWriter(withFinish)
	w := New(bw2, false, FormatJSON)
	if err := w.Finish(); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if err := bw2.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := withFinish.Close(); err != nil {
		t.Fatal(err)
	}
	content, err = os.ReadFile(withFinish.Name())
	if err != nil {
		t.Fatal(err)
	}
	var results []Result
	if err := json.Unmarshal(content, &results); err != nil {
		t.Fatalf("Finish output is not a valid JSON array: %v\nGot:\n%s", err, content)
	}
	if len(results) != 0 {
		t.Errorf("expected empty array from Finish with no results, got %d", len(results))
	}
}

func TestWriterResultCSVFile(t *testing.T) {
	tmp, err := os.CreateTemp("", "output-csv-*.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()

	bw := bufio.NewWriter(tmp)
	w := New(bw, false, FormatCSV)
	w.Emit(found("www.example.com", []dns.Record{
		{Type: "A", Value: "1.1.1.1"},
		{Type: "AAAA", Value: "2606::1"},
	}))
	if err := w.Finish(); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if err := bw.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatal(err)
	}

	content, err := os.ReadFile(tmp.Name())
	if err != nil {
		t.Fatal(err)
	}
	got := string(content)
	if !strings.Contains(got, "subdomain,type,value") {
		t.Errorf("expected CSV header, got:\n%s", got)
	}
	if !strings.Contains(got, "www.example.com,A,1.1.1.1") {
		t.Errorf("expected A row, got:\n%s", got)
	}
	if !strings.Contains(got, "www.example.com,AAAA,2606::1") {
		t.Errorf("expected AAAA row, got:\n%s", got)
	}
}

// TestWriterPlainAndRecords covers #34: piped text output is bare names, and
// -show-records appends TYPE=value pairs on stdout and in the file.
func TestWriterPlainAndRecords(t *testing.T) {
	recs := []dns.Record{{Type: "A", Value: "192.0.2.1"}, {Type: "AAAA", Value: "2001:db8::1"}}

	w := New(nil, true, FormatText)
	w.SetPlain(true)
	out := captureStdout(t, func() { w.Emit(found("www.example.com", recs)) })
	if out != "www.example.com\n" {
		t.Errorf("plain stdout = %q, want bare name", out)
	}

	var buf strings.Builder
	bw := bufio.NewWriter(&buf)
	w = New(bw, false, FormatText)
	w.SetPlain(true)
	w.SetShowRecords(true)
	out = captureStdout(t, func() { w.Emit(found("www.example.com", recs)) })
	if err := w.Finish(); err != nil {
		t.Fatal(err)
	}
	want := "www.example.com A=192.0.2.1 AAAA=2001:db8::1\n"
	if out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if buf.String() != want {
		t.Errorf("file = %q, want %q", buf.String(), want)
	}
}

func TestWriterJSONLStreams(t *testing.T) {
	var buf strings.Builder
	bw := bufio.NewWriter(&buf)
	w := New(bw, false, FormatJSONL)
	out := captureStdout(t, func() {
		w.Emit(found("a.example.com", []dns.Record{{Type: "A", Value: "192.0.2.1"}}))
		w.Emit(found("b.example.com", nil))
	})
	// Streamed before Finish: each line is a complete JSON object.
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d stdout lines, want 2: %q", len(lines), out)
	}
	for _, l := range lines {
		var r Result
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatalf("line %q is not valid JSON: %v", l, err)
		}
		if r.Records == nil {
			t.Errorf("line %q: records should be [] not null", l)
		}
	}
	if err := w.Finish(); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(buf.String()) != strings.TrimSpace(out) {
		t.Errorf("file output %q differs from stdout %q", buf.String(), out)
	}
	if f, err := ParseFormat("jsonl"); err != nil || f != FormatJSONL {
		t.Errorf("ParseFormat(jsonl) = %v, %v", f, err)
	}
}

// lockedBuf is a goroutine-safe buffer for capturing stderr.
type lockedBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// TestInfoDoesNotSpliceIntoProgress covers #36: verbose lines logged from many
// goroutines while the progress line redraws must each land on a clean line.
func TestInfoDoesNotSpliceIntoProgress(t *testing.T) {
	var buf lockedBuf
	w := New(nil, false, FormatText)
	w.stderr = &buf

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				w.Info("Resolved: host%d.example.com", i)
				w.Progress(50, int64(i), 100, 1)
			}
		}()
	}
	wg.Wait()
	w.ProgressDone()

	for _, line := range strings.Split(buf.b.String(), "\n") {
		// The visible text of a line is whatever follows its last carriage return.
		visible := strings.TrimSpace(line[strings.LastIndex(line, "\r")+1:])
		if strings.Contains(line, "Resolved:") && !strings.HasPrefix(visible, "Resolved:") {
			t.Fatalf("verbose line spliced into progress output: %q", line)
		}
	}
}

// TestResultClearsProgressOnTerminal: on a terminal a result must not be
// appended to the in-place progress line.
func TestResultClearsProgressOnTerminal(t *testing.T) {
	var buf lockedBuf
	w := New(nil, false, FormatText)
	w.stderr = &buf
	w.Progress(10, 1, 10, 0)
	_ = captureStdout(t, func() { w.Emit(found("www.example.com", nil)) })
	if w.progressLen != 0 || !strings.HasSuffix(buf.b.String(), "\r") {
		t.Errorf("progress line not cleared before result: %q", buf.b.String())
	}

	// Piped stdout can still share a merged stream with stderr (2>&1), so the
	// progress line is terminated in plain mode too (#78).
	var buf2 lockedBuf
	p := New(nil, false, FormatText)
	p.stderr = &buf2
	p.SetPlain(true)
	p.Progress(10, 1, 10, 0)
	_ = captureStdout(t, func() { p.Emit(found("www.example.com", nil)) })
	if p.progressLen != 0 {
		t.Error("plain mode must clear the progress line before a result")
	}
}

// TestProgressLinesMode: with SetProgressLines, progress is whole lines and no
// carriage return ever reaches the stream (#78).
func TestProgressLinesMode(t *testing.T) {
	var buf lockedBuf
	w := New(nil, false, FormatText)
	w.stderr = &buf
	w.SetProgressLines(true)
	w.Progress(10, 1, 10, 0)
	w.Progress(20, 2, 10, 1)
	w.Info("note")
	w.ProgressDone()
	got := buf.b.String()
	if strings.Contains(got, "\r") {
		t.Fatalf("carriage return in line-mode output: %q", got)
	}
	want := "Progress: 10.0% (1/10) | Found: 0\nProgress: 20.0% (2/10) | Found: 1\nnote\n"
	if got != want {
		t.Fatalf("output = %q, want %q", got, want)
	}
}

// TestSimulatedOutputIsMarked covers #53: every saved or structured format
// from a -simulate run identifies itself; live output is unchanged.
func TestSimulatedOutputIsMarked(t *testing.T) {
	recs := []dns.Record{{Type: "A", Value: "10.0.0.1"}}
	run := func(simulate bool, format Format) (stdout, file string) {
		var fb strings.Builder
		bw := bufio.NewWriter(&fb)
		w := New(bw, simulate, format)
		w.SetPlain(true)
		w.SetSeed(42)
		stdout = captureStdout(t, func() {
			w.Emit(found("www.example.com", recs))
			if err := w.Finish(); err != nil {
				t.Fatalf("Finish: %v", err)
			}
		})
		return stdout, fb.String()
	}

	for _, tc := range []struct {
		format Format
		marker string
	}{
		{FormatJSON, `"simulated": true`},
		{FormatJSONL, `"simulated":true`},
		{FormatCSV, "subdomain,type,value,simulated\nwww.example.com,A,10.0.0.1,true\n"},
	} {
		stdout, file := run(true, tc.format)
		if !strings.Contains(stdout, tc.marker) || !strings.Contains(file, tc.marker) {
			t.Errorf("format %d: marker %q missing\nstdout: %q\nfile: %q", tc.format, tc.marker, stdout, file)
		}
		liveOut, liveFile := run(false, tc.format)
		if strings.Contains(liveOut+liveFile, "simulated") {
			t.Errorf("format %d: live output marked simulated: %q", tc.format, liveOut+liveFile)
		}
	}

	stdout, file := run(true, FormatText)
	if stdout != "www.example.com\n" {
		t.Errorf("plain simulated stdout = %q, want the bare name", stdout)
	}
	if want := "# SIMULATED - not real DNS results (subenum -simulate -seed 42)\nwww.example.com\n"; file != want {
		t.Errorf("simulated text file = %q, want %q", file, want)
	}
	if _, liveFile := run(false, FormatText); liveFile != "www.example.com\n" {
		t.Errorf("live text file = %q", liveFile)
	}
}

// failWriter accepts limit bytes, then fails every write, like a disk filling
// up mid-scan.
type failWriter struct{ limit int }

func (f *failWriter) Write(p []byte) (int, error) {
	if len(p) <= f.limit {
		f.limit -= len(p)
		return len(p), nil
	}
	n := f.limit
	f.limit = 0
	return n, io.ErrShortWrite
}

// TestFinishReportsFileWriteErrors covers #30: an output file that cannot be
// fully written must surface an error from Finish for every format, so the
// CLI can exit non-zero and the TUI can warn.
func TestFinishReportsFileWriteErrors(t *testing.T) {
	for _, format := range []Format{FormatText, FormatJSON, FormatCSV, FormatJSONL} {
		buf := bufio.NewWriterSize(&failWriter{limit: 8}, 16)
		w := NewFile(buf, false, format)
		for i := 0; i < 20; i++ {
			w.Emit(found("host"+strings.Repeat("x", i)+".example.com", []dns.Record{{Type: "A", Value: "192.0.2.1"}}))
		}
		if err := w.Finish(); err == nil {
			t.Errorf("format %d: Finish returned nil after the file writer failed", format)
		}
	}
}

// TestTakeoverHintOutput covers #71: the hint appears in JSONL, in a CSV
// column, and in text with -show-records.
func TestTakeoverHintOutput(t *testing.T) {
	recs := []dns.Record{{Type: "CNAME", Value: "gone.example.net"}}
	run := func(format Format, setup func(*Writer)) string {
		w := New(nil, false, format)
		w.SetPlain(true)
		setup(w)
		return captureStdout(t, func() {
			w.Emit(Result{Result: scan.Result{Subdomain: "old.example.com", Records: recs, Takeover: "dangling"}})
			_ = w.Finish()
		})
	}
	if out := run(FormatJSONL, func(*Writer) {}); !strings.Contains(out, `"takeover_candidate":"dangling"`) {
		t.Errorf("jsonl: %q", out)
	}
	if out := run(FormatCSV, func(w *Writer) { w.SetTakeoverColumn(true) }); !strings.Contains(out, "takeover_candidate\n") || !strings.Contains(out, ",dangling\n") {
		t.Errorf("csv: %q", out)
	}
	if out := run(FormatText, func(w *Writer) { w.SetShowRecords(true) }); !strings.Contains(out, "TAKEOVER?=dangling") {
		t.Errorf("text: %q", out)
	}
	if out := run(FormatText, func(*Writer) {}); out != "old.example.com\n" {
		t.Errorf("text without -show-records = %q, want the bare name", out)
	}
}

// TestSetStdoutCapturesEveryFormat covers #158: with SetStdout, every format
// (and the jsonl summary) writes to the injected writer, never os.Stdout, so
// the CLI can run against in-memory streams.
func TestSetStdoutCapturesEveryFormat(t *testing.T) {
	for _, format := range []Format{FormatText, FormatJSON, FormatJSONL, FormatCSV} {
		var out, errOut bytes.Buffer
		w := New(nil, false, format)
		w.SetStdout(&out)
		w.SetStderr(&errOut)
		leaked := captureStdout(t, func() {
			w.Emit(found("www.example.com", []dns.Record{{Type: "A", Value: "192.0.2.1"}}))
			w.Summary(Summary{})
			if err := w.Finish(); err != nil {
				t.Fatal(err)
			}
		})
		if leaked != "" {
			t.Errorf("format %v: %q went to os.Stdout", format, leaked)
		}
		if !strings.Contains(out.String(), "www.example.com") {
			t.Errorf("format %v: injected stdout = %q, want the result", format, out.String())
		}
		if format == FormatJSONL && !strings.Contains(out.String(), "verdict") {
			t.Errorf("jsonl summary missing from injected stdout: %q", out.String())
		}
	}
}
