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
