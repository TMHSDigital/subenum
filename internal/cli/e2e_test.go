package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/internal/output"
)

// runCLI invokes runWith as the binary would, with args after the program
// name, optional stdin, and stdout captured. Stderr is discarded. Simulation
// mode keeps these tests free of network I/O. No process globals are swapped
// (#158).
func runCLI(t *testing.T, stdin string, args ...string) (int, string) {
	t.Helper()
	var stdout bytes.Buffer
	code := runWith(runArgs{args: args, stdin: strings.NewReader(stdin), stdout: &stdout, stderr: io.Discard})
	return code, stdout.String()
}

// lockedBuffer is a bytes.Buffer safe for concurrent writers, standing in
// for one pipe that both stdout and stderr write to.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// lineTrigger is a stdout that calls fire once, after n lines have been
// written, so a test can interrupt a scan partway through by its progress
// rather than after a wall-clock sleep a slow runner could outlast (#260).
type lineTrigger struct {
	lockedBuffer
	n     int
	lines int
	fire  func()
}

func (w *lineTrigger) Write(p []byte) (int, error) {
	n, err := w.lockedBuffer.Write(p)
	w.mu.Lock()
	before := w.lines
	w.lines += bytes.Count(p[:n], []byte("\n"))
	fire := before < w.n && w.lines >= w.n
	w.mu.Unlock()
	if fire {
		w.fire()
	}
	return n, err
}

// runCLIUntilLines runs the CLI like runCLIWith and calls fire once n lines
// of its stdout have been written.
func runCLIUntilLines(t *testing.T, n int, fire func(), a runArgs) (int, string) {
	t.Helper()
	stdout := &lineTrigger{n: n, fire: fire}
	a.stdin, a.stdout, a.stderr = strings.NewReader(""), stdout, io.Discard
	return runWith(a), stdout.String()
}

// runCLIWith is runCLI for a run that also sets test seams on runArgs
// (#266): stdin is empty, and stdout is returned.
func runCLIWith(t *testing.T, a runArgs) (int, string) {
	t.Helper()
	var stdout bytes.Buffer
	a.stdin, a.stdout, a.stderr = strings.NewReader(""), &stdout, io.Discard
	return runWith(a), stdout.String()
}

// runCLIMergedWith is runCLIMerged with test seams set on runArgs.
func runCLIMergedWith(t *testing.T, a runArgs) (int, string) {
	t.Helper()
	var merged lockedBuffer
	a.stdin, a.stdout, a.stderr = strings.NewReader(""), &merged, &merged
	return runWith(a), merged.String()
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// localArgs puts labTimingArgs in front of args, for a run that expects real
// answers from an in-process DNS server (#289).
func localArgs(args ...string) []string {
	return append(slices.Clone(labTimingArgs), args...)
}

const e2eWords = "www\nmail\napi\ndev\nshop\nblog\n"

func TestE2ESimulateJSON(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "wl.txt", e2eWords)
	code, out := runCLI(t, "", "-simulate", "-hit-rate", "100", "-progress=false", "-format", "json", "-w", wl, "example.com")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	var res []struct {
		Subdomain string `json:"subdomain"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("stdout is not one JSON document: %v\n%s", err, out)
	}
	if len(res) != 6 {
		t.Errorf("got %d results, want 6", len(res))
	}
}

func TestE2EDomainListSingleJSONArray(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "wl.txt", e2eWords)
	dl := writeFile(t, "domains.txt", "# targets\na.example\nb.example\n")
	code, out := runCLI(t, "", "-simulate", "-hit-rate", "100", "-progress=false", "-format", "json", "-w", wl, "-dL", dl)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	var res []struct {
		Subdomain string `json:"subdomain"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("-dL output is not a single JSON array: %v", err)
	}
	apexes := map[string]int{}
	for _, r := range res {
		apexes[r.Subdomain[strings.Index(r.Subdomain, ".")+1:]]++
	}
	if apexes["a.example"] != 6 || apexes["b.example"] != 6 {
		t.Errorf("results per apex = %v, want 6 each", apexes)
	}
}

// TestE2EDomainListNamesTarget covers #422: with nested -dL targets each
// result names the target that found it, in JSONL and in a CSV column.
func TestE2EDomainListNamesTarget(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "wl.txt", "api\napi.dev\n")
	dl := writeFile(t, "domains.txt", "example.com\ndev.example.com\n")
	code, out := runCLI(t, "", "-simulate", "-hit-rate", "100", "-progress=false", "-format", "jsonl", "-w", wl, "-dL", dl)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	got := map[string]bool{}
	for line := range strings.SplitSeq(strings.TrimSpace(out), "\n") {
		var r struct {
			Subdomain string `json:"subdomain"`
			Target    string `json:"target"`
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("bad JSONL line %q: %v", line, err)
		}
		if r.Subdomain == "" { // the summary line
			continue
		}
		got[r.Subdomain+" "+r.Target] = true
	}
	for _, want := range []string{
		"api.example.com example.com",
		"api.dev.example.com example.com",
		"api.dev.example.com dev.example.com",
		"api.dev.dev.example.com dev.example.com",
	} {
		if !got[want] {
			t.Errorf("missing result %q; got %v", want, got)
		}
	}

	code, out = runCLI(t, "", "-simulate", "-hit-rate", "100", "-progress=false", "-format", "csv", "-w", wl, "-dL", dl)
	if code != 0 {
		t.Fatalf("csv: exit %d", code)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if !strings.HasSuffix(strings.TrimSpace(lines[0]), ",target") {
		t.Fatalf("CSV header %q has no trailing target column", lines[0])
	}
	if !strings.Contains(out, "api.dev.dev.example.com,") || !strings.Contains(out, ",dev.example.com\n") {
		t.Errorf("CSV rows do not name their target:\n%s", out)
	}
}

// TestE2EDoHCredentialsStayOutOfReports covers #410: a DoH -dns-server
// whose URL carries a credential is not copied into the report, the JSONL
// summary line or the preflight error. The closed local port fails the
// preflight without sending anything off the machine.
func TestE2EDoHCredentialsStayOutOfReports(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	wl := writeFile(t, "wl.txt", "www\n")
	stats, res := filepath.Join(dir, "run.json"), filepath.Join(dir, "res.jsonl")
	code, stdout, stderr := runCLIStreams(t, "-silent", "-format", "jsonl", "-o", res, "-stats", stats, "-timeout", "300",
		"-attempts", "1", "-w", wl, "-dns-server", "https://user:s3cret@127.0.0.1:1/dns-query/t0ken", "example.com")
	if code == exitOK {
		t.Fatalf("exit %d; the preflight against a closed port should fail", code)
	}
	report, err := os.ReadFile(stats)
	if err != nil {
		t.Fatalf("reading -stats: %v\n%s", err, stderr)
	}
	results, _ := os.ReadFile(res)
	for name, text := range map[string]string{"report": string(report), "results": string(results), "stdout": stdout, "stderr": stderr} {
		if strings.Contains(text, "s3cret") || strings.Contains(text, "t0ken") || strings.Contains(text, "user:") {
			t.Errorf("%s carries the DoH credential:\n%s", name, text)
		}
	}
	if !strings.Contains(string(report), `"https://127.0.0.1:1/…"`) {
		t.Errorf("report does not name the resolver by scheme and host:\n%s", report)
	}
}

// TestE2EDoHPathStaysOutOfMessages checks that a DoH resolver's path and
// query appear in no message: the -axfr warning a failed name server lookup
// gives, the resumed run's banner, and the message for a resolver that
// changed since the stopped run.
func TestE2EDoHPathStaysOutOfMessages(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "wl.txt", "www\napi\nmail\nvpn\n")
	const doh = "https://127.0.0.1:1/q/t0ken?key=k3y"
	_, out := runCLIMerged(t, "-axfr", "-force", "-timeout", "300", "-attempts", "1", "-w", wl, "-dns-server", doh, "example.com")
	state := filepath.Join(t.TempDir(), "st.json")
	runCLIMerged(t, "-simulate", "-seed", "1", "-rate", "1", "-max-duration", "1s", "-state", state, "-w", wl, "-dns-server", doh, "example.com")
	_, resumed := runCLIMerged(t, "-resume", state)
	if !strings.Contains(resumed, "-dns-server https://127.0.0.1:1/…") {
		t.Errorf("resume banner does not show the resolver by scheme and host:\n%s", resumed)
	}
	for name, text := range map[string]string{"-axfr": out, "-resume": resumed} {
		if strings.Contains(text, "t0ken") || strings.Contains(text, "k3y") {
			t.Errorf("%s output carries the DoH path or query:\n%s", name, text)
		}
	}
	if got := displaySetting("dns-server", doh) + " " + displaySetting("r", "192.0.2.1,"+doh); got != "https://127.0.0.1:1/… 192.0.2.1:53,https://127.0.0.1:1/…" && got != "https://127.0.0.1:1/… 192.0.2.1,https://127.0.0.1:1/…" {
		t.Errorf("displaySetting = %q", got)
	}
	if got := displayArgs([]string{"-w", "x", "--dns-server=" + doh, "-r", doh, "--", "-dns-server"}); strings.Contains(strings.Join(got, " "), "t0ken") || got[6] != "-dns-server" {
		t.Errorf("displayArgs = %q", got)
	}
}

func TestE2EStdinWordlistPlainOutput(t *testing.T) {
	t.Parallel()
	code, out := runCLI(t, "WWW\nmail\n# comment\n", "-simulate", "-hit-rate", "100", "-progress=false", "-w", "-", "example.com")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	lines := strings.Fields(out)
	sort.Strings(lines)
	if strings.Join(lines, ",") != "mail.example.com,www.example.com" {
		t.Errorf("piped stdout = %q, want bare names", out)
	}
}

// TestE2EFullNamesInWordlist covers #351: full names pasted into -w are
// scanned as their prefixes, not with the target appended twice, and one
// note says so.
func TestE2EFullNamesInWordlist(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "full.txt", "api.lab.example\nwww.lab.example\n")
	code, stdout, stderr := runCLIStreams(t, "-simulate", "-seed", "1", "-hit-rate", "100", "-progress=false", "-w", wl, "lab.example")
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	lines := strings.Fields(stdout)
	sort.Strings(lines)
	if strings.Join(lines, ",") != "api.lab.example,www.lab.example" {
		t.Errorf("stdout = %q, want the names once under lab.example", stdout)
	}
	if !strings.Contains(stderr, "Note: 2 wordlist entries ended in lab.example; used them as prefixes") {
		t.Errorf("missing prefix note:\n%s", stderr)
	}
}

// TestE2EHosts covers #351: -hosts resolves full names, each under the
// most specific -dL target it belongs to, and skips names under none.
func TestE2EHosts(t *testing.T) {
	t.Parallel()
	hosts := writeFile(t, "hosts.txt", "# from another tool\napi.lab.example\nwww.lab.example\nvpn.dev.lab.example\nmail.other.example\n")
	targets := writeFile(t, "targets.txt", "lab.example\ndev.lab.example\n")
	code, stdout, stderr := runCLIStreams(t, "-simulate", "-seed", "1", "-hit-rate", "100", "-progress=false", "-hosts", hosts, "-dL", targets)
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	lines := strings.Fields(stdout)
	sort.Strings(lines)
	if strings.Join(lines, ",") != "api.lab.example,vpn.dev.lab.example,www.lab.example" {
		t.Errorf("stdout = %q, want the in-scope names once each", stdout)
	}
	if !strings.Contains(stderr, "Note: 1 -hosts names are under none of the targets; skipped them") {
		t.Errorf("missing out-of-scope note:\n%s", stderr)
	}
	for _, args := range [][]string{
		{"-hosts", hosts, "-w", hosts, "lab.example"},
		{"-hosts", hosts, "-recursive", "lab.example"},
	} {
		if code, _, stderr := runCLIStreams(t, append([]string{"-simulate"}, args...)...); code != exitUsage {
			t.Errorf("%v: exit %d, want usage error\n%s", args, code, stderr)
		}
	}
}

func TestE2ESeedReproducible(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "wl.txt", e2eWords+"vpn\ncdn\nadmin\nportal\n")
	args := []string{"-simulate", "-seed", "99", "-hit-rate", "50", "-t", "1", "-progress=false", "-show-records", "-w", wl, "example.com"}
	_, first := runCLI(t, "", args...)
	_, second := runCLI(t, "", args...)
	if first == "" || first != second {
		t.Errorf("same -seed gave different output:\n%s\n---\n%s", first, second)
	}
}

func TestE2EExitCodes(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "wl.txt", e2eWords)
	empty := writeFile(t, "empty.txt", "# only comments\n")
	// The second domain is so long that no wordlist entry fits under it, so
	// that target fails while the first completes.
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 54) + ".com"
	partial := writeFile(t, "partial.txt", "example.com\n"+long+"\n")
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"help", []string{"-h"}, 0},
		{"unknown flag", []string{"-nope"}, 2},
		{"missing domain", []string{"-w", wl}, 2},
		{"two domains", []string{"-simulate", "-w", wl, "a.example", "b.example"}, 2},
		{"invalid flag value after domain", []string{"-simulate", "-w", wl, "example.com", "-t", "0"}, 2},
		{"invalid format", []string{"-simulate", "-format", "xml", "-w", wl, "example.com"}, 2},
		{"-dL partial failure", []string{"-simulate", "-progress=false", "-w", wl, "-dL", partial}, 3},
		{"wordlist without valid entries", []string{"-simulate", "-w", empty, "example.com"}, 1},
		{"domain list without valid domains", []string{"-simulate", "-w", wl, "-dL", empty}, 1},
		{"unwritable output file", []string{"-simulate", "-progress=false", "-w", wl, "-o", t.TempDir(), "example.com"}, 1},
		{"ok", []string{"-simulate", "-progress=false", "-w", wl, "example.com"}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if code, _ := runCLI(t, "", tc.args...); code != tc.want {
				t.Errorf("exit %d, want %d", code, tc.want)
			}
		})
	}
}

// TestE2EFailedRunKeepsOutputFile covers #52: a run that fails preflight
// leaves an existing -o file byte-for-byte unchanged, while a run that
// finishes replaces it.
func TestE2EFailedRunKeepsOutputFile(t *testing.T) {
	t.Parallel()
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()

	wl := writeFile(t, "wl.txt", e2eWords)
	const prev = "PREVIOUS RESULTS\n"
	outPath := writeFile(t, "prev.txt", prev)

	code, _ := runCLI(t, "", "-dns-server", pc.LocalAddr().String(), "-timeout", "100", "-progress=false",
		"-format", "json", "-w", wl, "-o", outPath, "example.invalid")
	if code != 1 {
		t.Fatalf("exit %d, want 1 (preflight failure)", code)
	}
	if got, _ := os.ReadFile(outPath); string(got) != prev {
		t.Fatalf("output file changed by a failed run: %q", got)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(outPath), ".*.tmp")); len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}

	code, _ = runCLI(t, "", "-simulate", "-hit-rate", "100", "-progress=false", "-w", wl, "-o", outPath, "example.com")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got, _ := os.ReadFile(outPath); !strings.Contains(string(got), "www.example.com") {
		t.Fatalf("finished run did not replace the output file: %q", got)
	}
}

// TestE2EBadSeedsLeavesNoTempFile: an unreadable -seeds file fails the run
// before the -o file is opened, so no temporary file is left beside it (#212).
func TestE2EBadSeedsLeavesNoTempFile(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "wl.txt", e2eWords)
	dir := t.TempDir()
	outPath := filepath.Join(dir, "out.txt")

	code, _ := runCLI(t, "", "-simulate", "-progress=false", "-w", wl, "-o", outPath,
		"-seeds", filepath.Join(dir, "missing.json"), "example.com")
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("files left behind: %v", left)
	}
}

// TestE2EMultipleOutputs covers #334: -o is repeatable, a format prefix gives
// a file its own format, a file without one takes -format, and every file
// gets the full results and its own run-quality summary.
func TestE2EMultipleOutputs(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "wl.txt", e2eWords)
	dir := t.TempDir()
	names, table, plain := filepath.Join(dir, "names.txt"), filepath.Join(dir, "results.csv"), filepath.Join(dir, "results.jsonl")
	code, stdout := runCLI(t, "", "-simulate", "-hit-rate", "100", "-progress=false", "-type", "A", "-format", "jsonl", "-w", wl,
		"-o", "text:"+names, "-o", "CSV:"+table, "-o", plain, "example.com")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	words := strings.Fields(e2eWords)
	got := strings.Split(strings.TrimSpace(read(names)), "\n")
	if len(got) != len(words)+1 || !strings.HasPrefix(got[0], "# SIMULATED") {
		t.Fatalf("text file has %d lines, want the header and %d names:\n%s", len(got), len(words), read(names))
	}
	for _, line := range got[1:] {
		if !strings.HasSuffix(line, ".example.com") || strings.ContainsAny(line, " {,") {
			t.Fatalf("text file line %q is not a bare name", line)
		}
	}
	rows := strings.Split(strings.TrimSpace(read(table)), "\n")
	if len(rows) != len(words)+1 || !strings.HasPrefix(rows[0], "subdomain,type,value,simulated") || !strings.HasSuffix(rows[0], ",sources") {
		t.Fatalf("CSV file has %d lines, want a header with sources and %d rows:\n%s", len(rows), len(words), read(table))
	}
	// The unprefixed file and stdout both use -format jsonl and end with the
	// summary.
	for what, data := range map[string]string{"unprefixed -o file": read(plain), "stdout": stdout} {
		results, _ := jsonlRecords(t, data)
		lines := strings.Split(strings.TrimSpace(data), "\n")
		if len(results) != len(words) || !strings.Contains(lines[len(lines)-1], `"type":"summary"`) {
			t.Errorf("%s: %d results, want %d and a closing summary:\n%s", what, len(results), len(words), data)
		}
	}

	// The same file twice is a usage error, before anything is written.
	if code, _ := runCLI(t, "", "-simulate", "-progress=false", "-w", wl, "-o", names, "-o", "jsonl:"+names, "example.com"); code != 2 {
		t.Fatalf("-o given twice for one file: exit %d, want 2", code)
	}
	// A file that cannot be created fails the run without leaving the
	// temporary file of one opened before it.
	empty := t.TempDir()
	if code, _ := runCLI(t, "", "-simulate", "-progress=false", "-w", wl, "-o", filepath.Join(empty, "a.txt"), "-o", empty, "example.com"); code != 1 {
		t.Fatalf("unwritable second -o: exit %d, want 1", code)
	}
	if left, _ := os.ReadDir(empty); len(left) != 0 {
		t.Fatalf("files left behind: %v", left)
	}
}

// TestSplitOutputSpec: only a format name is a prefix, so a drive letter or
// a colon elsewhere stays in the path (#334).
func TestSplitOutputSpec(t *testing.T) {
	for _, tc := range []struct{ spec, format, path string }{
		{"names.txt", "", "names.txt"},
		{"jsonl:results.jsonl", "jsonl", "results.jsonl"},
		{"NDJSON:r", "NDJSON", "r"},
		{`C:\out\names.txt`, "", `C:\out\names.txt`},
		{"json:", "", "json:"},
		{"html:page", "", "html:page"},
	} {
		if format, path := splitOutputSpec(tc.spec); format != tc.format || path != tc.path {
			t.Errorf("splitOutputSpec(%q) = %q, %q; want %q, %q", tc.spec, format, path, tc.format, tc.path)
		}
	}
}

// runCLIMerged is runCLI with stdout and stderr sharing one stream, like
// `subenum ... 2>&1 | tee log`.
func runCLIMerged(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var merged lockedBuffer
	code := runWith(runArgs{args: args, stdin: strings.NewReader(""), stdout: &merged, stderr: &merged})
	return code, merged.String()
}

// TestE2EMergedStreamsHaveNoCarriageReturns covers #78: with stdout and
// stderr merged into a non-terminal, results are never glued onto a progress
// line. Progress is off by default there and whole lines when requested.
func TestE2EMergedStreamsHaveNoCarriageReturns(t *testing.T) {
	t.Parallel()
	var words strings.Builder
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&words, "w%d\n", i)
	}
	wl := writeFile(t, "wl.txt", words.String())
	base := []string{"-simulate", "-seed", "1", "-hit-rate", "50", "-rate", "15", "-w", wl, "example.com"}

	for _, tc := range []struct {
		name         string
		extra        []string
		wantProgress bool
	}{
		{"default", nil, false},
		{"explicit -progress", []string{"-progress"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out := runCLIMerged(t, append(tc.extra, base...)...)
			if code != 0 {
				t.Fatalf("exit %d\n%s", code, out)
			}
			if strings.Contains(out, "\r") {
				t.Fatalf("carriage return in merged output:\n%q", out)
			}
			results := 0
			for _, line := range strings.Split(out, "\n") {
				if strings.HasSuffix(line, ".example.com") {
					results++
					if strings.ContainsAny(line, " :") {
						t.Fatalf("result line is not a bare hostname: %q", line)
					}
				}
			}
			if results == 0 {
				t.Fatalf("no results in merged output:\n%s", out)
			}
			if got := strings.Contains(out, "Progress:"); got != tc.wantProgress {
				t.Fatalf("progress lines present = %v, want %v\n%s", got, tc.wantProgress, out)
			}
		})
	}
}

// TestE2EDomainFormsGiveIdenticalOutput covers #54: the same target written
// as Example.COM., example.com, a URL, or via -dL scans identically.
func TestE2EDomainFormsGiveIdenticalOutput(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "wl.txt", e2eWords)
	common := []string{"-simulate", "-seed", "7", "-hit-rate", "100", "-progress=false", "-w", wl}
	scan := func(args ...string) string {
		code, out := runCLI(t, "", append(append([]string{}, common...), args...)...)
		if code != 0 {
			t.Fatalf("%v: exit %d", args, code)
		}
		lines := strings.Fields(out)
		sort.Strings(lines)
		return strings.Join(lines, "\n")
	}
	want := scan("example.com")
	if !strings.Contains(want, "www.example.com") {
		t.Fatalf("baseline output missing www.example.com:\n%s", want)
	}
	dl := writeFile(t, "domains.txt", "Example.COM.\n")
	for _, args := range [][]string{{"Example.COM."}, {"https://example.com/"}, {"-dL", dl}} {
		if got := scan(args...); got != want {
			t.Errorf("%v output differs:\n%s\nwant:\n%s", args, got, want)
		}
	}
}

// TestE2ECLIPolish covers #58: missing arguments are named before the usage
// text, and -version prints before any simulation banner.
func TestE2ECLIPolish(t *testing.T) {
	t.Parallel()
	// Without -w the bundled list is used, and the user is told so (#63).
	// Simulated, so no DNS traffic leaves the test.
	code, out := runCLIMerged(t, "-simulate", "-hit-rate", "1", "-seed", "1", "example.com")
	if code != 0 || !strings.Contains(out, "No -w given: using the bundled top-5000 list") {
		t.Errorf("no -w: exit %d, output lacks the bundled-list notice:\n%.400s", code, out)
	}
	wl := writeFile(t, "wl.txt", e2eWords)
	_, out = runCLIMerged(t, "-w", wl)
	if !strings.Contains(out, "Error: missing <domain>") {
		t.Errorf("missing domain not named:\n%s", out)
	}
	code, out = runCLIMerged(t, "-simulate", "-version")
	if code != 0 || !strings.HasPrefix(out, ProgramName) || strings.Contains(out, "SIMULATION MODE ACTIVE") {
		t.Errorf("-simulate -version: exit %d, output:\n%s", code, out)
	}
}

// TestE2EHelpListsExitCodes covers #82: -h documents the exit codes.
func TestE2EHelpListsExitCodes(t *testing.T) {
	t.Parallel()
	code, out := runCLIMerged(t, "-h")
	if code != 0 || !strings.Contains(out, "Exit codes:") || !strings.Contains(out, "143") {
		t.Errorf("-h: exit %d, output missing the exit-code table:\n%s", code, out)
	}
	// Every subcommand appears in the usage lines, not only in the exit
	// codes (#379).
	usage, _, _ := strings.Cut(out, "\n  -")
	usage += "\n"
	for _, sub := range subcommands {
		if !strings.Contains(usage, "subenum "+sub+" ") && !strings.Contains(usage, "subenum "+sub+"\n") {
			t.Errorf("-h usage does not show `subenum %s`:\n%s", sub, usage)
		}
	}
}

// TestE2ESummary covers #70: jsonl output ends with a schema-versioned
// summary, and -stats records a verdict even when the scan fails.
func TestE2ESummary(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "wl.txt", e2eWords)
	code, out := runCLI(t, "", "-simulate", "-hit-rate", "100", "-progress=false", "-format", "jsonl", "-w", wl, "example.com")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var sum struct {
		Type    string `json:"type"`
		Schema  int    `json:"schema"`
		Verdict string `json:"verdict"`
		Targets []struct {
			Domain   string `json:"domain"`
			Status   string `json:"status"`
			Outcomes struct {
				Resolved int `json:"resolved"`
			} `json:"outcomes"`
		} `json:"targets"`
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &sum); err != nil {
		t.Fatalf("last jsonl line is not JSON: %v", err)
	}
	if sum.Type != "summary" || sum.Schema != 1 || sum.Verdict != "complete" ||
		len(sum.Targets) != 1 || sum.Targets[0].Status != "ok" || sum.Targets[0].Outcomes.Resolved != 6 {
		t.Fatalf("summary = %+v\nfrom %s", sum, lines[len(lines)-1])
	}
	if len(lines) != 7 {
		t.Errorf("got %d lines, want 6 results + 1 summary", len(lines))
	}

	// A preflight failure still writes -stats, with an unreliable verdict.
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	stats := filepath.Join(t.TempDir(), "run.json")
	code, _ = runCLI(t, "", "-dns-server", pc.LocalAddr().String(), "-timeout", "100", "-progress=false",
		"-stats", stats, "-w", wl, "example.invalid")
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	data, err := os.ReadFile(stats)
	if err != nil {
		t.Fatalf("-stats file not written: %v", err)
	}
	sum.Targets = nil
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatal(err)
	}
	if sum.Verdict != "unreliable" || len(sum.Targets) != 1 || sum.Targets[0].Status != "failed" {
		t.Fatalf("failed-run summary = %s", data)
	}
}

// TestE2EExclude covers #87: a recursive simulated scan with -exclude never
// reports names in the excluded branch, and the summary counts them.
func TestE2EExclude(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "wl.txt", "dev\nwww\napi\n")
	stats := filepath.Join(t.TempDir(), "run.json")
	code, out := runCLI(t, "", "-simulate", "-hit-rate", "100", "-progress=false", "-recursive", "-depth", "2",
		"-exclude", "*.dev.example.com", "-stats", stats, "-w", wl, "example.com")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, line := range strings.Fields(out) {
		if strings.HasSuffix(line, ".dev.example.com") {
			t.Fatalf("excluded name in results: %s", line)
		}
	}
	if !strings.Contains(out, "dev.example.com") || !strings.Contains(out, "dev.www.example.com") {
		t.Fatalf("in-scope names missing:\n%s", out)
	}
	data, err := os.ReadFile(stats)
	if err != nil {
		t.Fatal(err)
	}
	var sum struct {
		Targets []struct {
			Outcomes struct {
				Excluded int `json:"excluded"`
			} `json:"outcomes"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(data, &sum); err != nil || len(sum.Targets) != 1 || sum.Targets[0].Outcomes.Excluded != 3 {
		t.Fatalf("summary excluded count wrong (err %v): %s", err, data)
	}

	if code, _ := runCLI(t, "", "-simulate", "-exclude", "not a domain", "-w", wl, "example.com"); code != 2 {
		t.Errorf("invalid -exclude pattern: exit %d, want 2", code)
	}
}

// startNXServer is a minimal UDP DNS server that answers NXDOMAIN to every
// query, enough to drive live-mode CLI runs hermetically.
func startNXServer(t *testing.T) string {
	t.Helper()
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, src, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			resp := append([]byte(nil), buf[:n]...)
			resp[2] |= 0x80                   // QR: response
			resp[3] = (resp[3] & 0xF0) | 0x03 // RCODE: NXDOMAIN
			_, _ = pc.WriteTo(resp, src)
		}
	}()
	return pc.LocalAddr().String()
}

// TestE2EResolverPool covers #69: -r spreads lookups over the listed
// resolvers and the summary reports each one's accounting.
func TestE2EResolverPool(t *testing.T) {
	t.Parallel()
	trusted, r1, r2 := startNXServer(t), startNXServer(t), startNXServer(t)
	wl := writeFile(t, "wl.txt", e2eWords)
	list := writeFile(t, "resolvers.txt", "# pool\n"+r1+"\n"+r2+"\n")
	stats := filepath.Join(t.TempDir(), "run.json")
	code, _ := runCLI(t, "", append(localArgs("-dns-server", trusted, "-r", list, "-type", "A", "-progress=false",
		"-stats", stats, "-w", wl), "example.com")...)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	data, err := os.ReadFile(stats)
	if err != nil {
		t.Fatal(err)
	}
	var sum struct {
		Resolver  string `json:"resolver"`
		Resolvers []struct {
			Address string `json:"address"`
			Lookups int    `json:"lookups"`
		} `json:"resolvers"`
	}
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatal(err)
	}
	if sum.Resolver != trusted || len(sum.Resolvers) != 2 {
		t.Fatalf("summary resolvers wrong: %s", data)
	}
	total := 0
	for _, r := range sum.Resolvers {
		if r.Lookups == 0 {
			t.Errorf("resolver %s got no lookups: %s", r.Address, data)
		}
		total += r.Lookups
	}
	// Nothing in this zone exists, so there is no canary to vouch for a
	// member's NXDOMAIN answers, and each is confirmed by the other member
	// (#105): two lookups per wordlist entry.
	if total != 12 {
		t.Errorf("pool lookups = %d, want 12 (two per wordlist entry)", total)
	}

	bad := writeFile(t, "bad.txt", "dns.example.com\n")
	if code, _ := runCLI(t, "", "-r", bad, "-w", wl, "example.com"); code != 2 {
		t.Errorf("invalid resolver list: exit %d, want 2", code)
	}
}

// TestE2EDiff covers #84 and #110: -diff reports only added and removed
// names, exits 4 on changes, keeps the full results in -o, and suppresses
// "removed" when the run was not complete. A previous name this run did not
// find is reported removed only once a fresh lookup says NXDOMAIN; one that
// still resolves (it was not a candidate) or cannot be looked up is not.
func TestE2EDiff(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	zone := writeFile(t, "now.zone", "www A 192.0.2.10\nmail A 192.0.2.20\ndev A 192.0.2.30\nextra A 192.0.2.40\nlegacy TIMEOUT\n")
	lab := append([]string{"-simulate-zone", zone, "-progress=false"}, labSlowTimingArgs...)
	run := func(words string, extra ...string) (int, string) {
		wl := writeFile(t, "wl.txt", words)
		return runCLI(t, "", append(append(append([]string{}, lab...), extra...), "-w", wl, "lab.example")...)
	}
	// The previous run found names this run's wordlist does not contain:
	// api and deep.www are gone from the zone, extra is still there, and
	// legacy cannot be looked up.
	prev := writeFile(t, "prev.txt", "www.lab.example\nmail.lab.example\napi.lab.example\ndeep.www.lab.example\nextra.lab.example\nlegacy.lab.example\n")

	cur := filepath.Join(dir, "cur.jsonl")
	stats := filepath.Join(dir, "stats.json")
	code, out := run("www\nmail\ndev\n", "-format", "jsonl", "-diff", prev, "-o", cur, "-stats", stats)
	if code != 4 {
		t.Fatalf("exit %d, want 4 (changes)", code)
	}
	changes := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var r struct {
			Type      string `json:"type"`
			Subdomain string `json:"subdomain"`
			Change    string `json:"change"`
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("bad jsonl line %q: %v", line, err)
		}
		if r.Type != "summary" {
			changes[r.Subdomain] = r.Change
		}
	}
	want := map[string]string{"dev.lab.example": "added", "api.lab.example": "removed", "deep.www.lab.example": "removed"}
	if !maps.Equal(changes, want) {
		t.Fatalf("changes = %v, want %v", changes, want)
	}
	var summary output.Summary
	if data, err := os.ReadFile(stats); err != nil || json.Unmarshal(data, &summary) != nil {
		t.Fatalf("reading -stats: %v", err)
	}
	if d := summary.Diff; d == nil || d.Added != 1 || d.Removed != 2 || d.StillResolving != 1 || d.Unverified != 1 {
		t.Errorf("diff summary = %+v, want added 1, removed 2, still_resolving 1, unverified 1", d)
	}
	full, err := os.ReadFile(cur)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"www.lab.example", "mail.lab.example", "dev.lab.example"} {
		if !strings.Contains(string(full), `"subdomain":"`+name+`"`) {
			t.Errorf("-o is missing %s; it should hold the full results:\n%s", name, full)
		}
	}
	if strings.Contains(string(full), `"change"`) {
		t.Errorf("-o should hold plain results, not changes:\n%s", full)
	}

	// Text format, no changes against the file just written: exit 0, no output.
	if code, out := run("www\nmail\ndev\n", "-diff", cur); code != 0 || strings.TrimSpace(out) != "" {
		t.Fatalf("unchanged run: exit %d, output %q", code, out)
	}
	// Text prefixes.
	if _, out := run("www\nmail\ndev\nextra\n", "-diff", cur); !strings.Contains(out, "+ extra.lab.example") {
		t.Fatalf("text diff = %q, want '+ extra.lab.example'", out)
	}
	// A capped (degraded) run must not claim names were removed.
	if _, out := run("www\nmail\ndev\n", "-diff", prev, "-max-queries", "1"); strings.Contains(out, "- ") {
		t.Fatalf("degraded run reported removals: %q", out)
	}

	// The removal check spends only what is left of -max-queries (#276): 3
	// names tested of 5 leaves 2 of the 4 missing names to check; the other
	// 2 are unverified, not looked up.
	stats5 := filepath.Join(dir, "stats5.json")
	if code, _ := run("www\nmail\ndev\n", "-diff", prev, "-max-queries", "5", "-stats", stats5); code != 4 {
		t.Fatalf("budgeted diff: exit %d, want 4", code)
	}
	summary = output.Summary{}
	if data, err := os.ReadFile(stats5); err != nil || json.Unmarshal(data, &summary) != nil {
		t.Fatalf("reading -stats: %v", err)
	}
	if d := summary.Diff; d == nil || d.Removed+d.StillResolving+d.Unverified != 4 || d.Removed+d.StillResolving > 2 || d.Unverified < 2 {
		t.Errorf("budgeted diff summary = %+v, want at most 2 of 4 checked and the rest unverified", d)
	}
	// With the budget spent by the scan itself, nothing is looked up.
	stats3 := filepath.Join(dir, "stats3.json")
	run("www\nmail\ndev\n", "-diff", prev, "-max-queries", "3", "-stats", stats3)
	summary = output.Summary{}
	if data, err := os.ReadFile(stats3); err != nil || json.Unmarshal(data, &summary) != nil {
		t.Fatalf("reading -stats: %v", err)
	}
	if d := summary.Diff; d == nil || d.Unverified != 4 || d.Removed != 0 {
		t.Errorf("spent budget: diff summary = %+v, want all 4 unverified", d)
	}
}

// TestE2EPermute is #72's done-when: a found api.example.com seeds a second
// pass that finds a planted api-dev.example.com absent from the wordlist.
func TestE2EPermute(t *testing.T) {
	t.Parallel()
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch q.Name {
		case "example.com", "api.example.com", "api-dev.example.com":
			if q.Type == dnsmessage.TypeA {
				return dnstest.Reply{A: []string{"192.0.2.10"}}
			}
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	})
	wl := writeFile(t, "wl.txt", "api\nwww\n")
	stats := filepath.Join(t.TempDir(), "run.json")
	code, out := runCLI(t, "", append(localArgs("-dns-server", srv.Addr, "-type", "A", "-progress=false", "-permute",
		"-format", "jsonl", "-stats", stats, "-w", wl), "example.com")...)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	results := map[string]bool{}     // name -> permutation
	sources := map[string][]string{} // name -> sources (#273)
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var r struct {
			Type        string   `json:"type"`
			Subdomain   string   `json:"subdomain"`
			Permutation bool     `json:"permutation"`
			Sources     []string `json:"sources"`
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("bad line %q: %v", line, err)
		}
		if r.Type != "summary" {
			results[r.Subdomain] = r.Permutation
			sources[r.Subdomain] = r.Sources
		}
	}
	if got := sources["api-dev.example.com"]; !slices.Equal(got, []string{"permute"}) {
		t.Errorf("api-dev.example.com sources = %v, want permute", got)
	}
	if got := sources["api.example.com"]; !slices.Equal(got, []string{"wordlist"}) {
		t.Errorf("api.example.com sources = %v, want wordlist", got)
	}
	perm, ok := results["api-dev.example.com"]
	if !ok || !perm {
		t.Fatalf("results = %v, want api-dev.example.com found by the permutation pass", results)
	}
	if results["api.example.com"] {
		t.Error("api.example.com came from the wordlist, not the permutation pass")
	}
	data, _ := os.ReadFile(stats)
	var sum struct {
		Targets []struct {
			Permutation struct {
				Seeds, Candidates, Found int
			} `json:"permutation"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(data, &sum); err != nil || sum.Targets[0].Permutation.Found != 1 || sum.Targets[0].Permutation.Seeds != 1 {
		t.Fatalf("summary permutation = %+v (err %v)", sum.Targets, err)
	}
}

// TestE2EInconclusive covers #217: a name whose lookup keeps failing is
// written to the -inconclusive file, -retry-inconclusive looks it up again
// after the scan (and the report counts the retry), and without it the name
// is listed but not retried.
func TestE2EInconclusive(t *testing.T) {
	t.Parallel()
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch q.Name {
		case "example.com", "api.example.com":
			if q.Type == dnsmessage.TypeA {
				return dnstest.Reply{A: []string{"192.0.2.10"}}
			}
			return dnstest.Reply{}
		case "down.example.com":
			return dnstest.ServFail
		}
		return dnstest.NXDomain
	})
	wl := writeFile(t, "wl.txt", "api\nwww\ndown\n")
	run := func(retry bool) (queries int64, names string, retried int64) {
		dir := t.TempDir()
		incon, stats := filepath.Join(dir, "incon.txt"), filepath.Join(dir, "run.json")
		before := srv.QueriesFor("down.example.com", dnsmessage.TypeA)
		args := append(localArgs("-dns-server", srv.Addr, "-type", "A", "-progress=false", "-no-abort",
			"-inconclusive", incon, "-stats", stats, "-w", wl), "example.com")
		if retry {
			args = append([]string{"-retry-inconclusive"}, args...)
		}
		if code, _ := runCLI(t, "", args...); code != 0 {
			t.Fatalf("retry=%v: exit %d", retry, code)
		}
		data, err := os.ReadFile(incon)
		if err != nil {
			t.Fatal(err)
		}
		var sum struct {
			Targets []struct {
				Retried int64 `json:"retried"`
			} `json:"targets"`
		}
		raw, _ := os.ReadFile(stats)
		if err := json.Unmarshal(raw, &sum); err != nil || len(sum.Targets) != 1 {
			t.Fatalf("bad -stats file (%v): %s", err, raw)
		}
		return srv.QueriesFor("down.example.com", dnsmessage.TypeA) - before, string(data), sum.Targets[0].Retried
	}

	plain, names, retried := run(false)
	if names != "down.example.com\n" || retried != 0 {
		t.Errorf("without retry: -inconclusive file %q, retried %d; want down.example.com, 0", names, retried)
	}
	again, names, retried := run(true)
	if names != "down.example.com\n" || retried != 1 {
		t.Errorf("with retry: -inconclusive file %q, retried %d; want down.example.com, 1", names, retried)
	}
	if again <= plain {
		t.Errorf("down.example.com got %d queries with -retry-inconclusive, %d without; want more", again, plain)
	}
}

// TestE2EInternalAddresses covers #218: results whose addresses are private
// or loopback carry internal_address in JSONL and an INTERNAL= marker with
// -show-records, public ones carry neither, and the report counts them.
func TestE2EInternalAddresses(t *testing.T) {
	t.Parallel()
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		if q.Type != dnsmessage.TypeA {
			return dnstest.Reply{}
		}
		switch q.Name {
		case "example.com", "www.example.com":
			return dnstest.Reply{A: []string{"192.0.2.10"}}
		case "intranet.example.com":
			return dnstest.Reply{A: []string{"192.0.2.11", "10.1.2.3"}}
		case "lo.example.com":
			return dnstest.Reply{A: []string{"127.0.0.1"}}
		}
		return dnstest.NXDomain
	})
	wl := writeFile(t, "wl.txt", "www\nintranet\nlo\nnope\n")
	stats := filepath.Join(t.TempDir(), "run.json")
	code, out := runCLI(t, "", append(localArgs("-dns-server", srv.Addr, "-type", "A", "-progress=false",
		"-format", "jsonl", "-stats", stats, "-w", wl), "example.com")...)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	got := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var r struct {
			Type      string `json:"type"`
			Subdomain string `json:"subdomain"`
			Internal  string `json:"internal_address"`
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("bad line %q: %v", line, err)
		}
		if r.Type != "summary" {
			got[r.Subdomain] = r.Internal
		}
	}
	want := map[string]string{"www.example.com": "", "intranet.example.com": "private", "lo.example.com": "loopback"}
	if !maps.Equal(got, want) {
		t.Errorf("internal_address by name = %v, want %v", got, want)
	}
	var sum struct {
		Targets []struct {
			Internal int64 `json:"internal_addresses"`
		} `json:"targets"`
	}
	raw, _ := os.ReadFile(stats)
	if err := json.Unmarshal(raw, &sum); err != nil || len(sum.Targets) != 1 || sum.Targets[0].Internal != 2 {
		t.Errorf("report internal_addresses: %s (err %v), want 2", raw, err)
	}

	_, text := runCLI(t, "", append(localArgs("-dns-server", srv.Addr, "-type", "A", "-progress=false", "-show-records", "-w", wl), "example.com")...)
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		hasMarker := strings.Contains(line, " INTERNAL=")
		if strings.HasPrefix(line, "www.") == hasMarker {
			t.Errorf("text line %q: INTERNAL= marker present = %v", line, hasMarker)
		}
	}
}

// TestE2ETakeoverProviders covers #219: a -takeover-providers file turns a
// CNAME to an unlisted host into a provider: hint, and a bad file or
// -takeover-providers-only without a file is a usage error.
func TestE2ETakeoverProviders(t *testing.T) {
	t.Parallel()
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch q.Name {
		case "example.com":
			if q.Type == dnsmessage.TypeA {
				return dnstest.Reply{A: []string{"192.0.2.10"}}
			}
			return dnstest.Reply{}
		case "docs.example.com":
			return dnstest.Reply{CNAME: "acme.pages.example-cdn.net"}
		case "acme.pages.example-cdn.net":
			if q.Type == dnsmessage.TypeA {
				return dnstest.Reply{A: []string{"192.0.2.20"}}
			}
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	})
	wl := writeFile(t, "wl.txt", "docs\nwww\n")
	scan := func(extra ...string) (int, string) {
		args := append(localArgs("-dns-server", srv.Addr, "-type", "A,CNAME", "-progress=false", "-show-records", "-w", wl), extra...)
		return runCLI(t, "", append(args, "example.com")...)
	}
	if _, out := scan(); strings.Contains(out, "TAKEOVER?") {
		t.Errorf("built-in list flagged an unlisted host: %q", out)
	}
	providers := writeFile(t, "providers.txt", "# in-house\n.pages.example-cdn.net example-cdn\n")
	code, out := scan("-takeover-providers", providers)
	if code != 0 || !strings.Contains(out, "TAKEOVER?=provider:example-cdn") {
		t.Errorf("with -takeover-providers: exit %d, out %q; want a provider:example-cdn hint", code, out)
	}
	bad := writeFile(t, "bad.txt", ".pages.example-cdn.net\n")
	if code, _ := scan("-takeover-providers", bad); code != exitUsage {
		t.Errorf("bad provider file: exit %d, want %d", code, exitUsage)
	}
	if code, _ := scan("-takeover-providers-only"); code != exitUsage {
		t.Errorf("-takeover-providers-only without a file: exit %d, want %d", code, exitUsage)
	}
}

// TestE2EResume is #73's done-when: interrupting a simulated scan partway
// and running `subenum -resume <state>` gives the same final result set as
// an uninterrupted run with the same seed.
func TestE2EResume(t *testing.T) {
	t.Parallel()
	var words strings.Builder
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&words, "host%d\n", i)
	}
	wl := writeFile(t, "wl.txt", words.String())
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	outPath := filepath.Join(dir, "results.jsonl")
	names := func(jsonl string) map[string]bool {
		set := map[string]bool{}
		for _, line := range strings.Split(strings.TrimSpace(jsonl), "\n") {
			var r struct {
				Type      string `json:"type"`
				Subdomain string `json:"subdomain"`
			}
			if line != "" && json.Unmarshal([]byte(line), &r) == nil && r.Type != "summary" {
				set[r.Subdomain] = true
			}
		}
		return set
	}

	base := []string{"-simulate", "-seed", "7", "-hit-rate", "50", "-progress=false", "-format", "jsonl", "-w", wl}
	_, ref := runCLI(t, "", append(append([]string{}, base...), "example.com")...)
	want := names(ref)
	if len(want) < 10 {
		t.Fatalf("reference run found only %d names", len(want))
	}

	// Interrupted run: -rate 20 makes 40 names take ~2s; interrupt once
	// three results are out, whatever the runner's speed (#260). One worker
	// takes its rate slot only after the previous lookup, so a stalled
	// process cannot run the rest in a burst before the interrupt is handled,
	// as many workers holding slots reserved up front could (#289).
	signals := make(chan os.Signal, 1)
	code, first := runCLIUntilLines(t, 3, func() { signals <- os.Interrupt }, runArgs{signals: signals,
		args: append(append([]string{}, base...), "-t", "1", "-rate", "20", "-state", statePath, "-o", outPath, "example.com")})
	if code != 130 {
		t.Fatalf("interrupted run: exit %d, want 130", code)
	}
	if got := len(names(first)); got == 0 || got >= len(want) {
		t.Fatalf("interrupt did not land mid-scan: %d of %d names", got, len(want))
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("no resume state written: %v", err)
	}

	// Resume: the state file alone replays the original command line.
	code, resumed := runCLI(t, "", "-resume", statePath)
	if code != 0 {
		t.Fatalf("resumed run: exit %d", code)
	}
	if got := names(resumed); !maps.Equal(got, want) {
		t.Fatalf("resumed result set has %d names, uninterrupted %d", len(got), len(want))
	}
	if data, err := os.ReadFile(outPath); err != nil || !maps.Equal(names(string(data)), want) {
		t.Fatalf("-o after resume does not hold the full result set (err %v)", err)
	}

	// Resuming takes no arguments but the pacing flags (#309).
	if code, _ := runCLI(t, "", "-resume", statePath, "-type", "A"); code != 2 {
		t.Errorf("-resume with extra arguments: exit %d, want 2", code)
	}
}

// TestE2ESilent covers #128: -silent prints bare names on stdout and, on
// stderr, nothing but the one-line simulation warning.
func TestE2ESilent(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "wl.txt", e2eWords)
	args := []string{"-silent", "-simulate", "-seed", "1", "-hit-rate", "100", "-w", wl, "example.com"}
	code, stdout := runCLI(t, "", args...)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	names := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(names) != 6 {
		t.Fatalf("stdout = %q, want 6 bare names", stdout)
	}
	for _, n := range names {
		if !strings.HasSuffix(n, ".example.com") || strings.Contains(n, " ") {
			t.Errorf("stdout line %q is not a bare name", n)
		}
	}
	_, merged := runCLIMerged(t, args...)
	var other []string
	for _, line := range strings.Split(strings.TrimSpace(merged), "\n") {
		if !strings.HasSuffix(line, ".example.com") {
			other = append(other, line)
		}
	}
	if len(other) != 1 || !strings.Contains(other[0], "SIMULATION") {
		t.Errorf("stderr under -silent = %q, want only the simulation warning", other)
	}
}
