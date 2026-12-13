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

// TestGoVersionsAreWatched checks that a new Go patch release cannot go
// unnoticed for the two Go versions pinned by hand: go.mod's toolchain line
// and the Dockerfile's golang builder. A builder tag keeps its digest when a
// newer patch comes out, so the digest check alone never reports one.
func TestGoVersionsAreWatched(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		contents, err := os.ReadFile(path) //nolint:gosec // a repo file
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(contents), "\r\n", "\n")
	}
	goMod := read("go.mod")
	if !strings.Contains(goMod, "\ntoolchain go1.") {
		t.Error("go.mod has no toolchain line")
	}
	if !strings.Contains(read("Dockerfile"), " golang:1.") {
		t.Error("the Dockerfile has no golang:<version>-alpine builder")
	}
	vulncheck := filepath.Join(".github", "workflows", "vulncheck.yml")
	job := workflowJob(t, vulncheck, "govulncheck")
	for _, want := range []string{"toolchain: [ stable, docker-builder, go-mod ]", "^toolchain go", "golang:([0-9.]+)-alpine"} {
		if !strings.Contains(job, want) {
			t.Errorf("vulncheck.yml's govulncheck job lacks %q", want)
		}
	}
	script := read(filepath.Join(".github", "scripts", "pin-freshness.sh"))
	for _, want := range []string{"latest_go_patch()", `go_patch "go.mod toolchain"`, `go_patch "Docker builder Go"`, `[ "$gos" -ne 2 ]`} {
		if !strings.Contains(script, want) {
			t.Errorf("pin-freshness.sh lacks %q", want)
		}
	}
	release := workflowJob(t, filepath.Join(".github", "workflows", "go.yml"), "release")
	check := strings.Index(release, "name: Check the Docker builder's Go")
	goreleaser := strings.Index(release, "name: GoReleaser")
	if check < 0 || goreleaser < 0 || check > goreleaser {
		t.Error("go.yml's release job does not compare the Docker builder's Go with its own before GoReleaser")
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

// TestReleaseInstallRunsEachRelease covers #582: no CI job installed a new
// release the documented ways before users did. go.yml's tag run must call
// release-install.yml once the release and image are public, and that
// workflow must also run on a schedule and cover each install path, with
// the same Scoop installer pin as go.yml's packages job.
func TestReleaseInstallRunsEachRelease(t *testing.T) {
	goYML := filepath.Join(".github", "workflows", "go.yml")
	verify := workflowJob(t, goYML, "verify-release")
	for _, want := range []string{
		"needs: [ release, publish-image ]",
		"if: startsWith(github.ref, 'refs/tags/v')",
		"uses: ./.github/workflows/release-install.yml",
		"tag: ${{ github.ref_name }}",
	} {
		if !strings.Contains(verify, want) {
			t.Errorf("go.yml's verify-release job lacks %q", want)
		}
	}

	path := filepath.Join(".github", "workflows", "release-install.yml")
	contents, err := os.ReadFile(path) //nolint:gosec // a repo file
	if err != nil {
		t.Fatal(err)
	}
	wf := strings.ReplaceAll(string(contents), "\r\n", "\n")
	for _, want := range []string{
		"workflow_call:",
		"schedule:",
		"version: ${{ inputs.tag || 'latest' }}",
		`go install "github.com/TMHSDigital/subenum@${TAG}"`,
		"brew install TMHSDigital/subenum/subenum",
		"scoop install subenum/subenum",
		`docker run --rm "$image" -version`,
		`gh attestation verify "oci://$image"`,
	} {
		if !strings.Contains(wf, want) {
			t.Errorf("%s lacks %q", path, want)
		}
	}
	// The action's empty default: a use of ./ with no version input.
	action := workflowJob(t, path, "action")
	defaultUse := false
	for _, step := range strings.Split(action, "\n    - ")[1:] {
		if strings.Contains(step, "uses: ./\n") && !strings.Contains(step, "version:") {
			defaultUse = true
		}
	}
	if !defaultUse {
		t.Errorf("%s's action job never uses the action with an empty version", path)
	}

	for _, key := range []string{"SCOOP_INSTALLER_COMMIT: ", "SCOOP_INSTALLER_SHA256: "} {
		pin := func(text string) string {
			_, rest, ok := strings.Cut(text, key)
			if !ok {
				t.Fatalf("no %q", key)
			}
			value, _, _ := strings.Cut(rest, "\n")
			return strings.TrimSpace(value)
		}
		if got, want := pin(wf), pin(workflowJob(t, goYML, "packages")); got != want {
			t.Errorf("%s pins %s%s, go.yml's packages job %s", path, key, got, want)
		}
	}
}
