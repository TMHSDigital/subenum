package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// workflowJob returns the lines of one job in a workflow file: from its
// "  name:" key to the next job at the same indent.
func workflowJob(t *testing.T, path, job string) string {
	t.Helper()
	contents, err := os.ReadFile(path) //nolint:gosec // a repo file
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.ReplaceAll(string(contents), "\r\n", "\n"), "\n")
	var out []string
	in := false
	for _, line := range lines {
		isJob := strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") &&
			strings.HasSuffix(strings.TrimSpace(line), ":") && !strings.HasPrefix(strings.TrimSpace(line), "#")
		if isJob {
			if in {
				break
			}
			in = strings.TrimSpace(line) == job+":"
		}
		if in {
			out = append(out, line)
		}
	}
	if len(out) == 0 {
		t.Fatalf("%s has no job %q", path, job)
	}
	return strings.Join(out, "\n")
}

// TestToolPinsMoveTogether covers #599: the golangci-lint release CI lints
// with is also what the devcontainer installs, make lint expects and
// CONTRIBUTING.md names, and both govulncheck runs use one release, so a
// hand bump (Dependabot is off) cannot leave one behind.
func TestToolPinsMoveTogether(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		contents, err := os.ReadFile(path) //nolint:gosec // a repo file
		if err != nil {
			t.Fatal(err)
		}
		return string(contents)
	}
	goYML := read(filepath.Join(".github", "workflows", "go.yml"))
	pin := func(text, prefix string) string {
		t.Helper()
		_, rest, ok := strings.Cut(text, prefix)
		if !ok {
			t.Fatalf("no %q", prefix)
		}
		end := strings.IndexAny(rest, " \r\n")
		if end < 0 {
			end = len(rest)
		}
		return rest[:end]
	}
	_, lintStep, ok := strings.Cut(goYML, "golangci-lint-action@")
	if !ok {
		t.Fatal("go.yml does not run golangci-lint-action")
	}
	lintVersion := pin(lintStep, "version: ")
	for path, want := range map[string]string{
		filepath.Join(".devcontainer", "devcontainer.json"): "golangci-lint@" + lintVersion + " ",
		"Makefile":                               "GOLANGCI_LINT_VERSION := " + strings.TrimPrefix(lintVersion, "v"),
		filepath.Join("docs", "CONTRIBUTING.md"): "golangci-lint@" + lintVersion + "\n",
	} {
		if !strings.Contains(strings.ReplaceAll(read(path), "\r\n", "\n"), want) {
			t.Errorf("%s does not have %q, the golangci-lint go.yml runs", path, strings.TrimSpace(want))
		}
	}
	vuln := pin(goYML, "govulncheck@")
	if got := pin(read(filepath.Join(".github", "workflows", "vulncheck.yml")), "govulncheck@"); got != vuln {
		t.Errorf("vulncheck.yml runs govulncheck@%s, go.yml govulncheck@%s", got, vuln)
	}
}

// TestWorkflowsRetryAptGet covers #598: a mirror's momentary hiccup ("has no
// installation candidate") failed a whole Go run, so every apt-get in CI goes
// through apt-install.sh, which retries the update and the install together.
func TestWorkflowsRetryAptGet(t *testing.T) {
	workflows, err := filepath.Glob(filepath.Join(".github", "workflows", "*.y*ml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, wf := range workflows {
		contents, err := os.ReadFile(wf) //nolint:gosec // a repo file
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(contents), "\n") {
			if strings.Contains(line, "apt-get") {
				t.Errorf("%s:%d runs apt-get directly; use .github/scripts/apt-install.sh, which retries", wf, i+1)
			}
		}
	}
	script, err := os.ReadFile(filepath.Join(".github", "scripts", "apt-install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"for attempt in", "apt-get -o Acquire::Retries=3 update", "apt-get -o Acquire::Retries=3 install"} {
		if !strings.Contains(string(script), want) {
			t.Errorf("apt-install.sh lacks %q", want)
		}
	}
}

// TestPackagesChecksLatestRelease covers #598: the release job's manifest
// update may fail without failing the release, so the packages job must
// compare the committed formula with the latest release, rather than only
// regenerate the manifests for the formula's own tag, which passes stale ones.
func TestPackagesChecksLatestRelease(t *testing.T) {
	job := workflowJob(t, filepath.Join(".github", "workflows", "go.yml"), "packages")
	for _, want := range []string{
		"gh release view --repo",
		`if [ "$tag" != "$latest" ]; then`,
		"::error file=Formula/subenum.rb::",
	} {
		if !strings.Contains(job, want) {
			t.Errorf("go.yml's packages job lacks %q", want)
		}
	}
}
