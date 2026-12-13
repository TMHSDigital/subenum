package cli

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestActionDomainIsAName checks the action's scan step: the domain input
// is passed after a "--", so it is always read as a name, and a value that
// starts with "-" is refused with a usage error.
func TestActionDomainIsAName(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	data, err := os.ReadFile("action.yml") // the tests run from the module root (TestMain)
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^\s*(if \[ -n "\$DOMAINS_FILE" \]; then target=.*|if \[ -z "\$DOMAIN" \] && \[ -z "\$DOMAINS_FILE" \].*|case "\$DOMAIN" in -\*\).*)$`)
	lines := re.FindAllString(string(data), -1)
	if len(lines) != 3 {
		t.Fatalf("found %d of the step's 3 target lines in action.yml", len(lines))
	}
	script := strings.Join(lines, "\n") + "\nprintf '%s|' \"${target[@]}\"\n"
	run := func(domain string) (string, int) {
		cmd := exec.CommandContext(t.Context(), bash, "-s")
		cmd.Stdin = strings.NewReader(script)
		cmd.Env = append(os.Environ(), "DOMAIN="+domain, "DOMAINS_FILE=")
		out, err := cmd.CombinedOutput()
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			return string(out), ee.ExitCode()
		}
		return string(out), 0
	}
	if out, code := run("example.com"); code != 0 || out != "--|example.com|" {
		t.Errorf("example.com: exit %d, args %q; want -- then the name", code, out)
	}
	if out, code := run("-o=/tmp/x"); code != 2 || !strings.Contains(out, "domain must be a domain name") {
		t.Errorf("a value starting with -: exit %d, %q; want a usage error", code, out)
	}
}

// TestActionReasonIsText checks the scan step's handling of the verdict
// reason, which can quote what a server said: one line without control
// bytes, Markdown characters escaped for the job summary, and % encoded
// for the ::error:: workflow command, so it cannot start a command of its
// own.
func TestActionReasonIsText(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	data, err := os.ReadFile("action.yml")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^\s*(reason=\$\(printf .*|reason_md=.*|reason_cmd=.*)$`)
	lines := re.FindAllString(string(data), -1)
	if len(lines) != 3 {
		t.Fatalf("found %d of the step's 3 reason lines in action.yml", len(lines))
	}
	script := strings.Join(lines, "\n") + "\nprintf '%s\\n%s\\n' \"$reason_md\" \"$reason_cmd\"\n"
	// On stdin: Windows re-parses a -c argument and drops backslashes.
	cmd := exec.CommandContext(t.Context(), bash, "-s")
	cmd.Stdin = strings.NewReader(script)
	cmd.Env = append(os.Environ(), "reason=ok ![x](https://example.invalid/p.png) <b>\x1b[2J%0A\n::warning::x")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(got) != 2 {
		t.Fatalf("output %q: want the two forms on one line each", out)
	}
	if !strings.Contains(got[0], `\!\[x\]`) || strings.Contains(got[0], "<b>") || strings.ContainsRune(got[0], 0x1b) {
		t.Errorf("summary form %q", got[0])
	}
	if !strings.Contains(got[1], "%250A") || strings.ContainsRune(got[1], 0x1b) {
		t.Errorf("command form %q", got[1])
	}
}

// TestActionAnnotatesProblems covers #564: under the action's -silent the
// step log has no line about a failed source, zone transfer or target, so
// the scan step annotates each from the report, as one workflow command
// whose text cannot start another.
func TestActionAnnotatesProblems(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("no jq")
	}
	data, err := os.ReadFile("action.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	start := strings.Index(text, "# Under -silent the log has no line")
	end := strings.Index(text[max(start, 0):], "done\n")
	if start < 0 || end < 0 {
		t.Fatal("action.yml has no annotation block")
	}
	out := t.TempDir()
	run := `{"type":"summary","targets":[` +
		`{"domain":"a.example.com","sources":[{"name":"ct","error":"HTTP 503\n::error::x 100%"},{"name":"wayback","names":2}],"axfr_error":"no NS records"},` +
		`{"domain":"b.example.com","error":"no valid wordlist entries"},{"domain":"c.example.com"}]}`
	if err := os.WriteFile(filepath.Join(out, "run.json"), []byte(run), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), bash, "-s")
	cmd.Stdin = strings.NewReader(text[start : start+end+len("done\n")])
	cmd.Env = append(os.Environ(), "out="+filepath.ToSlash(out))
	got, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v\n%s", err, got)
	}
	want := "::warning::a.example.com: ct lookup failed: HTTP 503 ::error::x 100%25\n" +
		"::warning::a.example.com: zone transfer could not be attempted: no NS records\n" +
		"::warning::b.example.com: no valid wordlist entries\n"
	if string(got) != want {
		t.Errorf("annotations:\n%s\nwant:\n%s", got, want)
	}
}

// actionCarry runs the action's step that picks what the baseline artifact
// carries, after a stopped run whose resume state is state, and returns the
// files it put in the artifact. It skips without bash or jq.
func actionCarry(t *testing.T, state, resumed string) map[string]string {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("no jq")
	}
	data, err := os.ReadFile("action.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	start := strings.Index(text, `carry="$RUNNER_TEMP/subenum-carry"`)
	end := strings.Index(text, "# 0 = ok, 4 = changes found")
	if start < 0 || end < start {
		t.Fatal("action.yml has no baseline carry block")
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "state.json"), []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), bash, "-s")
	cmd.Stdin = strings.NewReader(text[start:end])
	slash := filepath.ToSlash
	cmd.Env = append(os.Environ(), "RUNNER_TEMP="+slash(dir), "GITHUB_OUTPUT="+slash(filepath.Join(dir, "github_output")),
		"BASELINE=b", "PREVIOUS=", "verdict=degraded", "out="+slash(out), "base="+slash(filepath.Join(dir, "base")),
		"resumed="+resumed, "key=0123abcd")
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("carry block: %v\n%s", err, msg)
	}
	files := map[string]string{}
	entries, _ := os.ReadDir(filepath.Join(dir, "subenum-carry"))
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(dir, "subenum-carry", e.Name()))
		files[e.Name()] = string(b)
	}
	return files
}

// TestActionCarriesStateWithoutResolverCredential checks that the baseline
// artifact carries a stopped run's resume state when its resolvers are plain
// addresses or DoH URLs with only the /dns-query path, and leaves the state
// out when a tls:// or https:// resolver has a user name, a query or another
// path, from the command line or from a setting.
func TestActionCarriesStateWithoutResolverCredential(t *testing.T) {
	state := func(args, settings string) string {
		return `{"version":1,"args":` + args + `,"settings":` + settings + `,"targets":[]}`
	}
	for _, tc := range []struct {
		name, state string
		carried     bool
	}{
		{"plain", state(`["-dns-server","1.1.1.1:53","--","example.com"]`, `{"dns-server":"1.1.1.1:53"}`), true},
		{"dns-query", state(`["-dns-server=https://doh.example/dns-query","example.com"]`, `{"dns-server":"https://doh.example/dns-query"}`), true},
		{"dot", state(`["example.com"]`, `{"dns-server":"tls://dot.example:853","r":"192.0.2.1,tls://dot.example"}`), true},
		{"path", state(`["-dns-server","https://doh.example/q/abc123","example.com"]`, `{}`), false},
		{"query", state(`["example.com"]`, `{"dns-server":"https://doh.example/dns-query?key=abc123"}`), false},
		{"userinfo", state(`["example.com"]`, `{"dns-server":"tls://user:abc123@dot.example"}`), false},
		{"inline -r", state(`["-r","192.0.2.1,HTTPS://doh.example/abc123","example.com"]`, `{}`), false},
	} {
		files := actionCarry(t, tc.state, "false")
		_, has := files["state.json"]
		if has != tc.carried {
			t.Errorf("%s: artifact carries state.json = %v, want %v", tc.name, has, tc.carried)
		}
		if tc.carried && files["state.key"] != "0123abcd\n" {
			t.Errorf("%s: state.key = %q, want the key", tc.name, files["state.key"])
		}
		for name, body := range files {
			if strings.Contains(body, "abc123") {
				t.Errorf("%s: artifact file %s holds the resolver's path, query or user name", tc.name, name)
			}
		}
	}
	// A resumed run that stops again with such a resolver still spends the
	// state it resumed, so the next run does not resume it again.
	files := actionCarry(t, state(`["example.com"]`, `{"dns-server":"https://doh.example/q/abc123"}`), "true")
	if _, ok := files["state-spent.txt"]; !ok || files["state.json"] != "" {
		t.Errorf("resumed run that stopped again: artifact %v, want only the spent marker", slices.Collect(maps.Keys(files)))
	}
}

// TestActionStateKeyIsAHash checks that the resume state's key, saved in the
// baseline artifact, is a SHA-256 of the inputs rather than their text, and
// that a key saved as text by an earlier release still matches.
func TestActionStateKeyIsAHash(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	data, err := os.ReadFile("action.yml")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^\s*(keytext=\$\(printf .*|key=\$\(printf .*|saved_key=.*)$`)
	lines := re.FindAllString(string(data), -1)
	if len(lines) != 3 {
		t.Fatalf("found %d of the step's 3 key lines in action.yml", len(lines))
	}
	script := strings.Join(lines, "\n") + "\nprintf '%s\\n' \"$key\"\n" +
		`if [ "$saved_key" = "$key" ] || [ "$saved_key" = "$keytext" ]; then echo match; else echo differ; fi` + "\n"
	run := func(saved string) []string {
		dir := t.TempDir()
		if saved != "" {
			if err := os.WriteFile(filepath.Join(dir, "state.key"), []byte(saved), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.CommandContext(t.Context(), bash, "-s")
		cmd.Stdin = strings.NewReader(script)
		cmd.Env = append(os.Environ(), "DOMAIN=example.com", "DOMAINS_FILE=", "WORDLIST=w.txt",
			"ARGS=-dns-server https://doh.example/q/abc123", "SARIF=", "out=/o", "prev=", "base="+filepath.ToSlash(dir))
		got, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.Fields(string(got))
	}
	got := run("")
	if len(got) != 2 || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(got[0]) {
		t.Fatalf("key %q: want a SHA-256 in hex", got)
	}
	if got := run(got[0] + "\n"); got[1] != "match" {
		t.Error("a hashed key saved by this release does not match")
	}
	legacy := "example.com\n\nw.txt\n-dns-server https://doh.example/q/abc123\n\n/o\n\n"
	if got := run(legacy); got[1] != "match" {
		t.Error("a key saved as text by an earlier release does not match")
	}
	if got := run("other\n"); got[1] != "differ" {
		t.Error("a different key matches")
	}
}

// actionSummary runs the action's job summary block with a stand-in for
// subenum that prints the arguments the report got, for a repository whose
// visibility is private ("true", "false" or "" when unknown) and a summary
// input. It returns the job summary and the step's log.
func actionSummary(t *testing.T, private, summary string) (string, string) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	data, err := os.ReadFile("action.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	start := strings.Index(text, "# Anyone who can read the repository can read the job summary")
	end := strings.Index(text, `carry="$RUNNER_TEMP/subenum-carry"`)
	if start < 0 || end < start {
		t.Fatal("action.yml has no job summary block")
	}
	dir := t.TempDir()
	stub := `subenum() { if [ "$2" = -h ]; then echo "Usage: subenum report"; return 0; fi; echo "### subenum: complete"; echo "args: $*"; }` + "\n"
	cmd := exec.CommandContext(t.Context(), bash, "-s")
	cmd.Stdin = strings.NewReader(stub + text[start:end])
	slash := filepath.ToSlash
	summaryFile := filepath.Join(dir, "summary")
	cmd.Env = append(os.Environ(), "out="+slash(dir), "GITHUB_STEP_SUMMARY="+slash(summaryFile), "prev=previous.jsonl",
		"verdict=complete", "reason_md=ok", "REPO_PRIVATE="+private, "SUMMARY="+summary)
	log, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("summary block: %v\n%s", err, log)
	}
	got, err := os.ReadFile(summaryFile)
	if err != nil {
		t.Fatal(err)
	}
	return string(got), string(log)
}

// TestActionSummaryOnPublicRepository checks that on a public repository, or
// one whose visibility is unknown, the job summary is the report without the
// results and changes it would list names from, and the step warns; that
// summary: full lists them there with a warning; and that a private
// repository gets the full summary without one.
func TestActionSummaryOnPublicRepository(t *testing.T) {
	for _, tc := range []struct {
		private, summary string
		lists, warns     bool
	}{
		{"false", "", false, true},
		{"", "", false, true},
		{"unknown", "", false, true},
		{"false", "full", true, true},
		{"true", "", true, false},
		{"true", "counts", false, false},
	} {
		summary, log := actionSummary(t, tc.private, tc.summary)
		lists := strings.Contains(summary, "-results") && strings.Contains(summary, "-changes")
		if lists != tc.lists || (!lists && (strings.Contains(summary, "-results") || strings.Contains(summary, "-changes"))) {
			t.Errorf("private=%q summary=%q: report %q, want the lists %v", tc.private, tc.summary, summary, tc.lists)
		}
		if !tc.lists && !strings.Contains(summary, "left out of this summary") {
			t.Errorf("private=%q summary=%q: the summary does not say the lists are left out:\n%s", tc.private, tc.summary, summary)
		}
		if warns := strings.Contains(log, "::warning::"); warns != tc.warns {
			t.Errorf("private=%q summary=%q: warns %v, want %v:\n%s", tc.private, tc.summary, warns, tc.warns, log)
		}
	}
}

// TestActionSummaryInputIsChecked checks that a summary value other than
// full, counts or empty is a usage error, not a silent full summary.
func TestActionSummaryInputIsChecked(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	data, err := os.ReadFile("action.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	start := strings.Index(text, `case "$SUMMARY" in`)
	end := strings.Index(text[max(start, 0):], "esac\n")
	if start < 0 || end < 0 {
		t.Fatal("action.yml does not check the summary input")
	}
	for value, want := range map[string]int{"": 0, "full": 0, "counts": 0, "Full": 2, "names": 2} {
		cmd := exec.CommandContext(t.Context(), bash, "-s")
		cmd.Stdin = strings.NewReader(text[start : start+end+len("esac\n")])
		cmd.Env = append(os.Environ(), "SUMMARY="+value)
		out, err := cmd.CombinedOutput()
		code := 0
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			code = ee.ExitCode()
		}
		if code != want {
			t.Errorf("summary %q: exit %d, want %d (%s)", value, code, want, out)
		}
	}
}

// TestReportCountsOnly checks what the action's counts summary relies on: a
// report given only the -stats file shows the counts of takeover candidates
// and changes but names none of them.
func TestReportCountsOnly(t *testing.T) {
	stats := writeFile(t, "run.json", `{"type":"summary","verdict":"complete","reason":"ok",`+
		`"targets":[{"domain":"example.com","verdict":"complete","found":3,"takeover_candidates":2}],`+
		`"diff":{"added":1,"removed":1,"changed":0}}`)
	var out, errOut bytes.Buffer
	if code := runReport([]string{"-stats", stats}, &out, &errOut); code != exitOK {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	got := out.String()
	if !strings.Contains(got, "**Takeover candidates:** 2") || !strings.Contains(got, "1 added, 1 removed, 0 changed") {
		t.Errorf("report lacks the counts:\n%s", got)
	}
	if strings.Contains(got, "\n- `") {
		t.Errorf("report lists names without -results or -changes:\n%s", got)
	}
}
