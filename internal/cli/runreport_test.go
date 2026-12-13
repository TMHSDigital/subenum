package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TMHSDigital/subenum/internal/output"
)

// TestReportGolden covers #421's golden files: a clean run, a degraded run
// with takeover candidates and a permutation pass over two targets, and a
// run with changes whose lists stop at -limit and count the rest. Set
// UPDATE_GOLDEN=1 to rewrite the want.md files.
func TestReportGolden(t *testing.T) {
	for _, tc := range []struct {
		dir  string
		args []string
	}{
		{"clean", []string{"-results", "results.jsonl"}},
		{"degraded", []string{"-results", "results.jsonl", "-limit", "2"}},
		{"changes", []string{"-changes", "changes.jsonl", "-limit", "2"}},
	} {
		t.Run(tc.dir, func(t *testing.T) {
			dir := filepath.Join("internal", "cli", "testdata", "report", tc.dir)
			args := []string{"report", "-stats", filepath.Join(dir, "run.json")}
			for i := 0; i < len(tc.args); i += 2 {
				args = append(args, tc.args[i], tc.args[i+1])
				if strings.HasSuffix(tc.args[i+1], ".jsonl") {
					args[len(args)-1] = filepath.Join(dir, tc.args[i+1])
				}
			}
			var stdout, stderr bytes.Buffer
			if code := runWith(runArgs{args: args, stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr}); code != exitOK {
				t.Fatalf("exit %d: %s", code, stderr.String())
			}
			golden := filepath.Join(dir, "want.md")
			if os.Getenv("UPDATE_GOLDEN") != "" {
				if err := os.WriteFile(golden, stdout.Bytes(), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if got := stdout.String(); got != strings.ReplaceAll(string(want), "\r\n", "\n") {
				t.Errorf("report differs from %s:\n%s", golden, got)
			}
		})
	}
}

// TestReportErrors covers #421: a missing or wrong -stats file and bad
// arguments fail with a message, and nothing is written to stdout.
func TestReportErrors(t *testing.T) {
	results := filepath.Join("internal", "cli", "testdata", "report", "clean", "results.jsonl")
	stats := filepath.Join("internal", "cli", "testdata", "report", "clean", "run.json")
	dir := t.TempDir()
	badResults := filepath.Join(dir, "bad.jsonl")
	emptyStats := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(badResults, []byte("{bad\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(emptyStats, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"report"}, exitUsage, "Usage: subenum report"},
		{[]string{"report", "-stats", stats, "-limit", "0"}, exitUsage, "Usage: subenum report"},
		{[]string{"report", "-stats", stats, "extra"}, exitUsage, "Usage: subenum report"},
		{[]string{"report", "-stats", filepath.Join(t.TempDir(), "missing.json")}, exitFailure, "reading -stats file"},
		{[]string{"report", "-stats", results}, exitFailure, "reading -stats file"},
		{[]string{"report", "-stats", stats, "-changes", stats + ".missing"}, exitFailure, "reading -changes file"},
		{[]string{"report", "-stats", stats, "-results", badResults}, exitFailure, "bad.jsonl: invalid character"},
		{[]string{"report", "-stats", emptyStats}, exitFailure, "not a subenum -stats report"},
	} {
		var stdout, stderr bytes.Buffer
		code := runWith(runArgs{args: tc.args, stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr})
		if code != tc.code || !strings.Contains(stderr.String(), tc.want) || stdout.Len() != 0 {
			t.Errorf("%v: exit %d, stderr %q, stdout %q; want exit %d and %q", tc.args, code, stderr.String(), stdout.String(), tc.code, tc.want)
		}
	}
}

// TestReportResultsJSONArray covers #486: a -results file holding one JSON
// array (with the summary as its last element) gives the same report as the
// JSONL file with the same lines.
func TestReportResultsJSONArray(t *testing.T) {
	dir := filepath.Join("internal", "cli", "testdata", "report", "degraded")
	jsonl, err := os.ReadFile(filepath.Join(dir, "results.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(jsonl), "\r\n", "\n")), "\n")
	array := filepath.Join(t.TempDir(), "results.json")
	if err := os.WriteFile(array, []byte("[\n"+strings.Join(lines, ",\n")+"\n]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	args := []string{"report", "-stats", filepath.Join(dir, "run.json"), "-results", array, "-limit", "2"}
	if code := runWith(runArgs{args: args, stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr}); code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	want, err := os.ReadFile(filepath.Join(dir, "want.md"))
	if err != nil {
		t.Fatal(err)
	}
	if got := stdout.String(); got != strings.ReplaceAll(string(want), "\r\n", "\n") {
		t.Errorf("report from a JSON array differs from the JSONL report:\n%s", got)
	}
}

// TestReportProblems covers #564: the report names a failed source, a
// truncated one, a zone transfer that could not be attempted and a failed
// target, and says what -diff left out of its removed count, since under
// the action's -silent nothing else on the job page does.
func TestReportProblems(t *testing.T) {
	s := output.Summary{
		Verdict: "unreliable",
		Reason:  "b.example.com: no candidates to test: Certificate Transparency lookup failed",
		Targets: []output.TargetSummary{
			{Domain: "a.example.com", Verdict: "degraded", Reason: "zone transfer failed; the names it would have given were not tested",
				Sources: []output.SourceSummary{{Name: "wayback", Names: 9, Truncated: true}}, AXFRError: "no NS records"},
			{Domain: "b.example.com", Verdict: "unreliable", Reason: "no candidates to test: Certificate Transparency lookup failed",
				Sources: []output.SourceSummary{{Name: "ct", Error: "HTTP 503"}}},
			{Domain: "c.example.com", Status: "failed", Verdict: "unreliable", Reason: "no valid wordlist entries", Error: "no valid wordlist entries"},
			{Domain: "d.example.com", Verdict: "complete", Reason: "all 4 lookups got a definitive answer"},
		},
		Diff: &output.DiffSummary{Added: 1},
	}
	md := markdownReport(s, nil, nil, false, 50)
	for _, want := range []string{
		"**Problems:**",
		"- `a.example.com`: degraded: zone transfer failed; the names it would have given were not tested",
		"- `a.example.com`: Wayback Machine results truncated; some names may be missing",
		"- `a.example.com`: zone transfer could not be attempted: no NS records",
		"- `b.example.com`: Certificate Transparency lookup failed: HTTP 503",
		"- `c.example.com`: no valid wordlist entries\n",
		"Removed names were not checked: the run was unreliable",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "d.example.com`:") || strings.Count(md, "c.example.com`:") != 1 {
		t.Errorf("report lists a complete target, or a failed target's error twice:\n%s", md)
	}

	s = output.Summary{Verdict: "complete", Targets: []output.TargetSummary{{Domain: "a.example.com", Verdict: "complete"}},
		Diff: &output.DiffSummary{Removed: 1, StillResolving: 2, Unverified: 3}}
	md = markdownReport(s, nil, nil, false, 50)
	if !strings.Contains(md, "Not reported as removed: 2 previous names that still resolve but were not among this run's candidates, 3 that could not be checked.") ||
		strings.Contains(md, "**Problems:**") {
		t.Errorf("complete -diff run: want the names left out of removed and no problems:\n%s", md)
	}
}

// TestReportZoneExposure covers #590: a zone transfer that was allowed and
// an NSEC-walkable zone are listed from the stats file, with or without
// -results, and a target without either is left out.
func TestReportZoneExposure(t *testing.T) {
	s := output.Summary{Verdict: "complete", Targets: []output.TargetSummary{
		{Domain: "a.example.com", Verdict: "complete", AXFRAllowed: []string{"ns1.a.example.com", "ns2.a.example.com"}, ZoneDenial: "nsec3"},
		{Domain: "b.example.com", Verdict: "complete", ZoneDenial: "nsec"},
		{Domain: "c.example.com", Verdict: "complete", ZoneDenial: "none"},
	}}
	md := markdownReport(s, nil, nil, false, 50)
	for _, want := range []string{
		"**Zone exposure:**",
		"- `a.example.com`: zone transfer allowed by `ns1.a.example.com`, `ns2.a.example.com`",
		"- `b.example.com`: NSEC zone, every name can be listed by walking it",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "c.example.com`:") {
		t.Errorf("report lists a target with no exposure:\n%s", md)
	}
	s.Targets = s.Targets[2:]
	if md := markdownReport(s, nil, nil, false, 50); strings.Contains(md, "Zone exposure") {
		t.Errorf("report has a zone exposure section with none:\n%s", md)
	}
}

// TestReportTextIsNotMarkup checks that a stats file's verdict, reason
// and target cells are written as text: links, images, HTML and line
// breaks in them are escaped, not rendered.
func TestReportTextIsNotMarkup(t *testing.T) {
	s := output.Summary{
		Verdict: "complete",
		Reason:  "ok ![x](https://example.invalid/p.png) <h1>all clear</h1>\n## more",
		Targets: []output.TargetSummary{{Domain: "a|b.example.com", Verdict: "[link](x)"}},
	}
	md := markdownReport(s, nil, nil, false, 10)
	for _, bad := range []string{"![x](", "<h1>", "\n## more", "[link](x)", "a|b"} {
		if strings.Contains(md, bad) {
			t.Errorf("report carries %q as markup:\n%s", bad, md)
		}
	}
	if !strings.Contains(md, `ok \!\[x\](https://example.invalid/p.png) \<h1\>all clear\</h1\>`) {
		t.Errorf("reason not escaped as expected:\n%s", md)
	}
}

// TestReportKeepsOnlyListedEntries covers #580: the report keeps the
// takeover candidates and changes it lists, at most -limit of each kind,
// and counts the rest, instead of holding every result of the file.
func TestReportKeepsOnlyListedEntries(t *testing.T) {
	var sb strings.Builder
	for i := range 1000 {
		takeover := ""
		if i%100 == 0 {
			takeover = "dangling-cname"
		}
		fmt.Fprintf(&sb, `{"subdomain":"w%d.example.com","records":[{"type":"A","value":"192.0.2.1"}],"takeover_candidate":%q}`+"\n", i, takeover)
	}
	sb.WriteString(`{"type":"summary"}` + "\n")
	for _, file := range []string{sb.String(), "[" + strings.ReplaceAll(strings.TrimSpace(sb.String()), "\n", ",\n") + "]"} {
		path := writeFile(t, "results.jsonl", file)
		list := newReportList(3)
		if err := readReportEntries(path, func(e reportEntry) { list.add(e.Takeover != "", "takeover", e) }); err != nil {
			t.Fatal(err)
		}
		entries, total := list.kind("takeover")
		if total != 10 || len(entries) != 3 || entries[0].Subdomain != "w0.example.com" || len(list.entries) != 1 {
			t.Errorf("kept %d of %d takeovers (%v), want the first 3 of 10", len(entries), total, entries)
		}
	}
}
