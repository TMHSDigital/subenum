package cli

import (
	"errors"
	"os"
	"os/exec"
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
		cmd := exec.CommandContext(t.Context(), bash, "-c", script)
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
