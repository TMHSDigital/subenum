package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/tui"
)

// redirectTUIConfig points the TUI's last.json at a temporary directory, so
// a test neither reads nor writes the user's own.
func redirectTUIConfig(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	switch runtime.GOOS {
	case "windows":
		t.Setenv("AppData", dir)
	case "darwin":
		t.Setenv("HOME", dir)
	default:
		t.Setenv("XDG_CONFIG_HOME", dir)
	}
}

// driveTUI runs cmd and every command its messages lead to, feeding each
// message to m, until none is left.
func driveTUI(t *testing.T, m tea.Model, cmd tea.Cmd) tea.Model {
	t.Helper()
	queue := []tea.Cmd{cmd}
	for len(queue) > 0 {
		c := queue[0]
		queue = queue[1:]
		if c == nil {
			continue
		}
		switch msg := c().(type) {
		case nil:
		case tea.BatchMsg:
			queue = append(queue, msg...)
		default:
			var next tea.Cmd
			m, next = m.Update(msg)
			queue = append(queue, next)
		}
	}
	return m
}

// jsonlNames reads the result names of a JSONL results file, sorted.
func jsonlNames(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // the test's own file
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var r output.Result
		if json.Unmarshal([]byte(line), &r) == nil && r.Subdomain != "" {
			names = append(names, r.Subdomain)
		}
	}
	slices.Sort(names)
	return names
}

// TestTUISavedProgressResumesInTheCLI covers #609: a TUI scan that Max
// Duration stopped offers "save progress", which writes the CLI's resume
// state format, and `subenum -resume` on that file finishes the scan: its
// results file then holds what an uninterrupted scan finds.
func TestTUISavedProgressResumesInTheCLI(t *testing.T) {
	redirectTUIConfig(t)
	dir := t.TempDir()
	words := make([]string, 200)
	for i := range words {
		words[i] = "host" + strings.Repeat("x", i%3) + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	wl := writeFile(t, "w.txt", strings.Join(words, "\n")+"\n")
	out := filepath.Join(dir, "tui.jsonl")
	state := filepath.Join(dir, "state.json")

	var m tea.Model = tui.New(tui.Options{Version: "test", Domain: "example.com", Seed: 7, StateFile: state, Settings: map[string]string{
		"w": wl, "simulate": "true", "hit-rate": "30", "type": "A", "rate": "100", "max-duration": "300ms", "o": out, "format": "jsonl",
	}})
	m, _ = m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m, load := m.Update(tea.KeyPressMsg{Code: 'r', Mod: tea.ModCtrl})
	m = driveTUI(t, m, load)
	m, _ = m.Update(tea.KeyPressMsg{Code: 'p', Text: "p"})
	if _, err := os.Stat(state); err != nil {
		t.Fatalf("p wrote no state file: %v\n%s", err, m.View().Content)
	}
	stopped := jsonlNames(t, out)
	t.Logf("the TUI stopped with %d results", len(stopped))

	code, log := runCLIMerged(t, "-resume", state, "-rate", "0")
	if code != exitOK {
		t.Fatalf("subenum -resume: exit %d\n%s", code, log)
	}
	if !strings.Contains(log, "Resuming example.com at wordlist entry") {
		t.Errorf("the CLI did not resume the TUI's position\n%s", log)
	}
	want := filepath.Join(dir, "whole.jsonl")
	if code, log := runCLIMerged(t, "-simulate", "-seed", "7", "-hit-rate", "30", "-type", "A", "-w", wl, "-o", want, "-format", "jsonl", "-progress=false", "example.com"); code != exitOK {
		t.Fatalf("uninterrupted scan: exit %d\n%s", code, log)
	}
	got, all := jsonlNames(t, out), jsonlNames(t, want)
	if !slices.Equal(got, all) {
		t.Errorf("TUI part (%d names) plus CLI resume gave %d names, an uninterrupted scan %d:\n got %v\nwant %v", len(stopped), len(got), len(all), got, all)
	}
	if len(stopped) >= len(all) {
		t.Errorf("the TUI scan was not stopped early: %d of %d names", len(stopped), len(all))
	}
}

// TestTUIResumeRefusesWhatItCannotContinue covers #609: -tui -resume
// continues one target's main pass, so a state of several targets, or one
// whose main pass had finished, is sent to the command line instead.
func TestTUIResumeRefusesWhatItCannotContinue(t *testing.T) {
	t.Parallel()
	for name, st := range map[string]resumeState{
		"two targets":   {Version: resumeStateVersion, Args: []string{"-simulate", "-dL", "d.txt"}, Targets: []resumeTarget{{Domain: "a.example"}, {Domain: "b.example"}}},
		"main finished": {Version: resumeStateVersion, Args: []string{"-simulate", "-permute", "a.example"}, Targets: []resumeTarget{{Domain: "a.example", MainDone: true}}},
	} {
		path := filepath.Join(t.TempDir(), "state.json")
		if err := writeResumeState(path, st); err != nil {
			t.Fatal(err)
		}
		st.path = path
		f, _, fs, err := parseFlags(st.Args)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tuiResumeTarget(&st, f, fs, nil); err == nil || !strings.Contains(err.Error(), "subenum -resume") {
			t.Errorf("%s: err %v, want it to point at subenum -resume", name, err)
		}
	}
}

// TestResumeArgsKeepTUI covers #609: -tui may stand next to -resume, which
// then replays the state's command line in the TUI; the other flags are
// still only the pacing ones.
func TestResumeArgsKeepTUI(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state.json")
	st := resumeState{Version: resumeStateVersion, Args: []string{"-simulate", "-w", "w.txt", "example.com"}, Targets: []resumeTarget{{Domain: "example.com"}}}
	if err := writeResumeState(path, st); err != nil {
		t.Fatal(err)
	}
	args, got, err := resumeArgs([]string{"-tui", "-resume", path, "-rate", "5"})
	if err != nil || got == nil {
		t.Fatalf("resumeArgs: %v", err)
	}
	if args[0] != "-tui" || !slices.Contains(args, "-rate=5") || !slices.Contains(args, "example.com") {
		t.Errorf("args %q, want -tui, the saved command line and -rate=5", args)
	}
	if _, _, err := resumeArgs([]string{"-tui", "-resume", path, "-w", "other.txt"}); err == nil {
		t.Error("-w next to -tui -resume was accepted")
	}
}
