package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestNoticeFiles(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"LICENSE":     "x",
		"COPYING.txt": "x",
		"PATENTS":     "x",
		"License-MIT": "x",
		"license.go":  "package x",
		"README.md":   "x",
		"NOTICE.md":   "x",
	})
	got, err := noticeFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := "COPYING.txt LICENSE License-MIT NOTICE.md PATENTS"
	if strings.Join(got, " ") != want {
		t.Errorf("noticeFiles = %v, want %s", got, want)
	}
}

func TestWrite(t *testing.T) {
	goroot := writeFiles(t, map[string]string{"LICENSE": "Go BSD\r\n", "PATENTS": "grant\n"})
	a := writeFiles(t, map[string]string{"LICENSE": "MIT A\n\n"})
	var buf bytes.Buffer
	err := write(&buf, "go1.26.11", goroot, []module{{Path: "example.com/a", Version: "v1.2.3", Dir: a}}, []dataNotice{{Name: "data/words.txt", Text: "MIT W"}})
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"Go standard library go1.26.11", "Go BSD\n", "grant\n", "example.com/a v1.2.3", "MIT A\n", "data/words.txt (embedded data)", "MIT W\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\r") {
		t.Error("output keeps CRLF line endings")
	}
	if strings.Index(out, "Go BSD") > strings.Index(out, "MIT A") {
		t.Error("standard library notice should come first")
	}

	none := writeFiles(t, map[string]string{"README.md": "x"})
	err = write(&bytes.Buffer{}, "go", goroot, []module{{Path: "example.com/none", Dir: none}}, nil)
	if err == nil || !strings.Contains(err.Error(), "example.com/none") {
		t.Errorf("module without a licence: err = %v, want an error naming it", err)
	}
}

// TestRepoModules runs the generator over subenum itself: every module the
// binary links must be listed and have a licence file.
func TestRepoModules(t *testing.T) {
	mods, err := listModules(filepath.Join("..", ".."), ".")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, m := range mods {
		have[m.Path] = true
		if m.Path == "github.com/TMHSDigital/subenum" {
			t.Error("the main module is listed")
		}
	}
	for _, want := range []string{"charm.land/bubbletea/v2", "golang.org/x/net", "golang.org/x/sys", "github.com/atotto/clipboard"} {
		if !have[want] {
			t.Errorf("module %s missing from %v", want, mods)
		}
	}
	goroot, err := goEnv("GOROOT")
	if err != nil {
		t.Fatal(err)
	}
	if err := write(&bytes.Buffer{}, "go", goroot, mods, nil); err != nil {
		t.Fatal(err)
	}
}

// TestBundledData covers #602: the notices file carries the MIT notice
// of the SecLists wordlist embedded in the binary, read from the file's
// own header, and a data file without a header is an error.
func TestBundledData(t *testing.T) {
	data, err := dataNotices(filepath.Join("..", ".."), bundledData)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := write(&buf, "go", writeFiles(t, map[string]string{"LICENSE": "Go BSD\n"}), nil, data); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"data/subdomains-5k.txt (embedded data)", "SecLists", "MIT License", "Copyright (c) 2018 Daniel Miessler", "THE SOFTWARE IS PROVIDED \"AS IS\""} {
		if !strings.Contains(out, want) {
			t.Errorf("notices lack %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\nwww\n") || strings.Contains(out, "# ") {
		t.Errorf("notices copy more than the comment block, or keep its markers:\n%s", out)
	}

	bare := writeFiles(t, map[string]string{"words.txt": "www\nmail\n"})
	if _, err := dataNotices(bare, []string{"words.txt"}); err == nil || !strings.Contains(err.Error(), "words.txt") {
		t.Errorf("data file without a notice: err = %v, want an error naming it", err)
	}
}

// TestReleaseGOOS keeps releaseGOOS in step with the builds' goos list in
// .goreleaser.yaml, so a new release OS cannot leave its modules out of the
// notices (#367).
func TestReleaseGOOS(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", ".goreleaser.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var lists []string
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "goos: ["); ok {
			lists = append(lists, strings.Join(strings.Fields(strings.NewReplacer(",", " ", "]", "", `"`, "").Replace(v)), " "))
		}
	}
	if len(lists) != 1 {
		t.Fatalf(".goreleaser.yaml has %d goos lists (%q), want one", len(lists), lists)
	}
	if got := strings.Join(releaseGOOS, " "); got != lists[0] {
		t.Errorf("releaseGOOS = %s, .goreleaser.yaml builds for %s", got, lists[0])
	}
}
