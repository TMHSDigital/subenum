package output

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// Package-level tests for the results file, SARIF, summary and diff/quiet
// writers (#171), which were reached only by the CLI's end-to-end tests.

// noTempFiles fails if dir holds a leftover temporary results file.
func noTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("temporary file left behind: %s", e.Name())
		}
	}
}

func TestFileCommitReplacesTarget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "results.txt")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := CreateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("new\n"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "old\n" {
		t.Fatalf("target changed before Close: %q", got)
	}
	if err := f.Close(true); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "new\n" {
		t.Fatalf("target after commit = %q", got)
	}
	if err := f.Close(true); err != nil {
		t.Fatalf("second Close = %v, want a no-op", err)
	}
	noTempFiles(t, dir)
}

func TestFileDiscardKeepsTarget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "results.txt")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := CreateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("partial\n")
	if err := f.Close(false); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "old\n" {
		t.Fatalf("discarded run changed the target: %q", got)
	}
	noTempFiles(t, dir)

	// A new path that is never committed is never created.
	fresh := filepath.Join(dir, "fresh.txt")
	f, err = CreateFile(fresh)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close(false)
	if _, err := os.Stat(fresh); !os.IsNotExist(err) {
		t.Fatalf("uncommitted new file exists: %v", err)
	}
	noTempFiles(t, dir)
}

// TestFileKeepsOutputWhenRenameFails covers #499: when the finished
// temporary file cannot replace the target, it is kept and the error says
// where, instead of the run's output being deleted.
func TestFileKeepsOutputWhenRenameFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "results.txt")
	f, err := CreateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("found.example.com\n"); err != nil {
		t.Fatal(err)
	}
	// A non-empty directory now in the target's place cannot be renamed
	// over, on any platform.
	if err := os.MkdirAll(filepath.Join(path, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	err = f.Close(true)
	if err == nil {
		t.Fatal("Close succeeded although the target cannot be replaced")
	}
	entries, rerr := os.ReadDir(dir)
	if rerr != nil {
		t.Fatal(rerr)
	}
	var kept string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			kept = filepath.Join(dir, e.Name())
		}
	}
	if kept == "" {
		t.Fatalf("the temporary file was removed; error: %v", err)
	}
	if got, _ := os.ReadFile(kept); string(got) != "found.example.com\n" {
		t.Errorf("kept file holds %q", got)
	}
	if !strings.Contains(err.Error(), kept) {
		t.Errorf("error %q does not name the kept file %s", err, kept)
	}
}

// TestCreateFileLongName covers #540: a target whose name is near the file
// system's 255-byte limit can be written, since its temporary file's name
// carries only part of it. The name ends in a multi-byte character that the
// cut must not split.
func TestCreateFileLongName(t *testing.T) {
	dir := t.TempDir()
	name := strings.Repeat("a", 199) + strings.Repeat("é", 20) + ".txt" // 243 bytes
	if got := tempBase(name); len(got) != 199 {
		t.Fatalf("tempBase kept %d bytes, want the 199 before the character the cut falls in", len(got))
	}
	path := filepath.Join(dir, name)
	f, err := CreateFile(path)
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	if _, err := f.WriteString("www.example.com\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(true); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "www.example.com\n" {
		t.Errorf("the file holds %q (err %v)", got, err)
	}
	noTempFiles(t, dir)
}

// TestWriteFile covers the helper the side files share (#331): it replaces
// an existing file without leaving a temporary file, and fails cleanly when
// the file cannot be created.
func TestWriteFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(path, []byte("new\n")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "new\n" {
		t.Fatalf("file after WriteFile = %q", got)
	}
	noTempFiles(t, dir)
	if err := WriteFile(filepath.Join(dir, "missing", "state.json"), []byte("x")); err == nil {
		t.Fatal("WriteFile in a missing directory succeeded")
	}
	noTempFiles(t, dir)
}

func TestCreateFileMissingDirectory(t *testing.T) {
	if _, err := CreateFile(filepath.Join(t.TempDir(), "missing", "results.txt")); err == nil {
		t.Fatal("CreateFile in a missing directory succeeded")
	}
}

func TestCreateFileWritesNonRegularTargetDirectly(t *testing.T) {
	fi, err := os.Stat(os.DevNull)
	if err != nil || fi.Mode().IsRegular() {
		t.Skipf("%s is not a device here", os.DevNull)
	}
	f, err := CreateFile(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	if f.tmp {
		t.Fatal("a device target got a temporary file")
	}
	_, _ = f.WriteString("discarded\n")
	if err := f.Close(true); err != nil {
		t.Fatal(err)
	}
}

func readSARIF(t *testing.T, path string) (sarifLog, []byte) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc sarifLog
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	return doc, data
}

func TestWriteSARIFNoResults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.sarif")
	results := []Result{{Result: scan.Result{Subdomain: "www.example.com", Records: []dns.Record{{Type: "A", Value: "192.0.2.1"}}}}}
	if err := WriteSARIF(path, "v1.2.3", results, nil); err != nil {
		t.Fatal(err)
	}
	doc, data := readSARIF(t, path)
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || doc.Runs[0].Tool.Driver.Name != "subenum" || doc.Runs[0].Tool.Driver.Version != "v1.2.3" {
		t.Fatalf("document header = %+v", doc)
	}
	// Code scanning rejects null arrays: both must be present and empty.
	for _, want := range []string{`"results": []`, `"rules": []`} {
		if !bytes.Contains(data, []byte(want)) {
			t.Errorf("SARIF lacks %s:\n%s", want, data)
		}
	}
}

// TestWriteSARIFZoneExposure covers #590: a target whose name servers
// allowed a zone transfer, or whose zone is NSEC-walkable, becomes a SARIF
// result on its own rule, located on the target.
func TestWriteSARIFZoneExposure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.sarif")
	targets := []TargetSummary{
		{Domain: "a.example", AXFRAllowed: []string{"ns1.a.example", "ns2.a.example"}, ZoneDenial: "nsec"},
		{Domain: "b.example", ZoneDenial: "nsec3"},
	}
	if err := WriteSARIF(path, "v1", nil, targets); err != nil {
		t.Fatal(err)
	}
	doc, _ := readSARIF(t, path)
	run := doc.Runs[0]
	var rules []string
	for _, r := range run.Tool.Driver.Rules {
		rules = append(rules, r.ID)
	}
	if !slices.Equal(rules, []string{"subenum/axfr-allowed", "subenum/nsec-walkable"}) {
		t.Fatalf("rules = %v", rules)
	}
	if len(run.Results) != 2 {
		t.Fatalf("results = %+v; want one per exposure of a.example", run.Results)
	}
	for _, r := range run.Results {
		if r.Locations[0].PhysicalLocation.ArtifactLocation.URI != "a.example" || len(r.PartialFingerprints) != 1 {
			t.Errorf("result %+v; want located on a.example with a fingerprint", r)
		}
	}
	if m := run.Results[0].Message.Text; run.Results[0].RuleID != "subenum/axfr-allowed" || !strings.Contains(m, "ns1.a.example, ns2.a.example") {
		t.Errorf("zone transfer result %q (%s)", m, run.Results[0].RuleID)
	}
}

// TestWriteSARIFHTTPSAlias covers #438: a takeover hint from an AliasMode
// HTTPS target names the alias target in its message.
func TestWriteSARIFHTTPSAlias(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.sarif")
	results := []Result{{Result: scan.Result{Subdomain: "pages.example.com", Records: []dns.Record{{Type: "HTTPS", Value: "0 acme.github.io"}}, Takeover: "provider:github-pages"}}}
	if err := WriteSARIF(path, "v1", results, nil); err != nil {
		t.Fatal(err)
	}
	doc, _ := readSARIF(t, path)
	if msg := doc.Runs[0].Results[0].Message.Text; !strings.Contains(msg, "pages.example.com has an HTTPS alias to acme.github.io") {
		t.Errorf("message = %q, want the alias target named", msg)
	}
}

func TestWriteSARIFTakeovers(t *testing.T) {
	cname := []dns.Record{{Type: "CNAME", Value: "gone.herokuapp.com."}}
	results := []Result{
		{Result: scan.Result{Subdomain: "a.example.com", Records: cname, Takeover: "dangling:heroku"}},
		{Result: scan.Result{Subdomain: "a.example.com", Records: cname, Takeover: "provider:heroku"}},
		{Result: scan.Result{Subdomain: "b.example.com", Takeover: "dangling"}},
		{Result: scan.Result{Subdomain: "c.example.com", Records: cname, Takeover: "dangling:heroku"}},
		{Result: scan.Result{Subdomain: "www.example.com"}},
		{Result: scan.Result{Subdomain: "sub.example.com", Records: []dns.Record{{Type: "NS", Value: "ns1.gone.example"}}, Takeover: "dangling-ns"}},
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "out.sarif")
	if err := WriteSARIF(path, "v1", results, nil); err != nil {
		t.Fatal(err)
	}
	doc, first := readSARIF(t, path)
	run := doc.Runs[0]
	if len(run.Results) != 5 {
		t.Fatalf("%d results, want the 5 takeover candidates", len(run.Results))
	}
	if msg := run.Results[4].Message.Text; run.Results[4].RuleID != "subenum/dangling-ns" || !strings.Contains(msg, "sub.example.com is delegated to ns1.gone.example") || run.Results[4].Level != "error" {
		t.Errorf("dangling-ns result = %+v", run.Results[4])
	}
	var ruleIDs []string
	for _, r := range run.Tool.Driver.Rules {
		ruleIDs = append(ruleIDs, r.ID)
	}
	wantRules := []string{"subenum/dangling-cname", "subenum/dangling-cname/heroku", "subenum/dangling-ns", "subenum/takeover-prone-provider/heroku"}
	if strings.Join(ruleIDs, ",") != strings.Join(wantRules, ",") {
		t.Fatalf("rules = %v, want each once, sorted: %v", ruleIDs, wantRules)
	}

	levels := map[string]string{}
	fingerprints := map[string]bool{}
	for _, r := range run.Results {
		levels[r.RuleID] = r.Level
		fp := r.PartialFingerprints["subenumTakeover/v1"]
		if fp == "" || fingerprints[fp] {
			t.Errorf("fingerprint %q missing or repeated", fp)
		}
		fingerprints[fp] = true
		if r.Locations[0].PhysicalLocation.ArtifactLocation.URI == "" {
			t.Errorf("result without a location: %+v", r)
		}
	}
	if levels["subenum/dangling-cname/heroku"] != "error" || levels["subenum/dangling-cname"] != "error" || levels["subenum/takeover-prone-provider/heroku"] != "note" {
		t.Fatalf("levels = %v", levels)
	}
	if msg := run.Results[0].Message.Text; !strings.Contains(msg, "a.example.com is a CNAME for gone.herokuapp.com") {
		t.Fatalf("message = %q, want the CNAME target named", msg)
	}

	// The same input writes the same bytes, so fingerprints are stable
	// across runs.
	again := filepath.Join(dir, "again.sarif")
	if err := WriteSARIF(again, "v1", results, nil); err != nil {
		t.Fatal(err)
	}
	if _, second := readSARIF(t, again); !bytes.Equal(first, second) {
		t.Fatal("SARIF output is not deterministic")
	}
}

func TestWriteSARIFUnwritablePath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "missing", "out.sarif")
	if err := WriteSARIF(path, "v1", []Result{{Result: scan.Result{Subdomain: "a.example.com", Takeover: "dangling"}}}, nil); err == nil {
		t.Fatal("WriteSARIF to a missing directory succeeded")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("partial file exists: %v", err)
	}
}

func TestWriteSummaryFile(t *testing.T) {
	dir := t.TempDir()
	for _, verdict := range []string{"complete", "degraded", "unreliable", "interrupted", "failed"} {
		path := filepath.Join(dir, verdict+".json")
		in := Summary{Type: "summary", Schema: SummarySchema, Verdict: verdict, Reason: "test",
			Targets: []TargetSummary{{Domain: "example.com", Status: "ok", Verdict: verdict}}}
		if err := WriteSummaryFile(path, in); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var out Summary
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("%s: invalid JSON: %v", verdict, err)
		}
		if out.Verdict != verdict || len(out.Targets) != 1 || out.Targets[0].Processed != 0 {
			t.Fatalf("%s: round trip = %+v", verdict, out)
		}
	}
	noTempFiles(t, dir)
	if err := WriteSummaryFile(filepath.Join(dir, "missing", "s.json"), Summary{}); err == nil {
		t.Fatal("WriteSummaryFile to a missing directory succeeded")
	}
}

func TestSummaryLineOnlyInJSONL(t *testing.T) {
	for _, format := range []Format{FormatText, FormatJSON, FormatCSV, FormatJSONL} {
		var stdout, file bytes.Buffer
		bw := bufio.NewWriter(&file)
		w := New(bw, false, format)
		w.SetStdout(&stdout)
		w.Summary(Summary{Type: "summary", Verdict: "complete"})
		_ = bw.Flush()
		has := strings.Contains(stdout.String(), `"verdict":"complete"`) && strings.Contains(file.String(), `"verdict":"complete"`)
		if has != (format == FormatJSONL) {
			t.Errorf("format %v: summary on stdout/file = %v, want %v", format, has, format == FormatJSONL)
		}
	}
}

func TestDiffOutput(t *testing.T) {
	results := []Result{
		{Result: scan.Result{Subdomain: "new.example.com", Records: []dns.Record{{Type: "A", Value: "192.0.2.1"}}}, Change: "added"},
		{Result: scan.Result{Subdomain: "old.example.com"}, Change: "removed"},
		{Result: scan.Result{Subdomain: "moved.example.com", Records: []dns.Record{{Type: "A", Value: "192.0.2.3"}}}, Change: "changed"},
	}
	emit := func(format Format) string {
		var stdout bytes.Buffer
		w := New(nil, false, format)
		w.SetStdout(&stdout)
		w.SetPlain(true)
		w.SetDiff(true)
		for _, r := range results {
			w.Emit(r)
		}
		if err := w.Finish(); err != nil {
			t.Fatal(err)
		}
		return stdout.String()
	}

	if got, want := emit(FormatText), "+ new.example.com\n- old.example.com\n~ moved.example.com\n"; got != want {
		t.Errorf("text diff = %q, want %q", got, want)
	}
	csvOut := emit(FormatCSV)
	if !strings.HasPrefix(csvOut, "subdomain,type,value,change\n") || !strings.Contains(csvOut, "new.example.com,A,192.0.2.1,added") ||
		!strings.Contains(csvOut, "old.example.com,,,removed") || !strings.Contains(csvOut, "moved.example.com,A,192.0.2.3,changed") {
		t.Errorf("csv diff =\n%s", csvOut)
	}
	jsonl := emit(FormatJSONL)
	for _, want := range []string{`"change":"added"`, `"change":"removed"`, `"change":"changed"`} {
		if !strings.Contains(jsonl, want) {
			t.Errorf("jsonl diff lacks %s:\n%s", want, jsonl)
		}
	}
}

func TestQuietKeepsNoticesAndErrors(t *testing.T) {
	var stderr bytes.Buffer
	w := New(nil, false, FormatText)
	w.SetStderr(&stderr)
	w.SetQuiet(true)
	w.Info("info line")
	w.Notice("notice line")
	w.Error("bad %s", "thing")
	got := stderr.String()
	if strings.Contains(got, "info line") {
		t.Errorf("Info printed under SetQuiet: %q", got)
	}
	if !strings.Contains(got, "notice line\n") || !strings.Contains(got, "Error: bad thing\n") {
		t.Errorf("stderr = %q, want the notice and the error", got)
	}

	stderr.Reset()
	w.SetQuiet(false)
	w.Info("info line")
	if stderr.String() != "info line\n" {
		t.Errorf("Info without quiet = %q", stderr.String())
	}
}

// TestWriteSARIFDanglingSRV covers #486: a dangling SRV target maps to its
// own rule, whose ID code scanning uses to dedupe alerts.
func TestWriteSARIFDanglingSRV(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.sarif")
	results := []Result{{Result: scan.Result{Subdomain: "_sip._tcp.example.com", Records: []dns.Record{{Type: "SRV", Value: "10 60 5060 gone.example.net"}}, Takeover: dns.DanglingSRV}}}
	if err := WriteSARIF(path, "v1", results, nil); err != nil {
		t.Fatal(err)
	}
	doc, _ := readSARIF(t, path)
	rules := doc.Runs[0].Tool.Driver.Rules
	if len(rules) != 1 || rules[0].ID != "subenum/dangling-srv" || rules[0].Name != "DanglingSRV" || doc.Runs[0].Results[0].RuleID != "subenum/dangling-srv" {
		t.Errorf("rules %+v, result rule %q; want subenum/dangling-srv named DanglingSRV", rules, doc.Runs[0].Results[0].RuleID)
	}
}

// TestTextPartialSuffix covers #486: with -show-records, a partial result's
// text line says so.
func TestTextPartialSuffix(t *testing.T) {
	var out bytes.Buffer
	w := New(nil, false, FormatText)
	w.SetStdout(&out)
	w.SetShowRecords(true)
	w.Emit(Result{Result: scan.Result{Subdomain: "a.example.com", Records: []dns.Record{{Type: "A", Value: "192.0.2.1"}}, Partial: true}})
	if line := strings.TrimSpace(out.String()); !strings.HasSuffix(line, " PARTIAL") {
		t.Errorf("text line %q, want it to end with PARTIAL", line)
	}
}
