package cli

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
