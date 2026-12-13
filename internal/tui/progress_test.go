package tui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/TMHSDigital/subenum/internal/output"
)

// progressWords is a list long enough that a paced scan stops in it.
func progressWords(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	for i := range 200 {
		b.WriteString("node")
		b.WriteString(strings.Repeat("y", i%3))
		b.WriteByte(byte('a' + i%26))
		b.WriteByte(byte('a' + i/26))
		b.WriteByte('\n')
	}
	path := filepath.Join(t.TempDir(), "w.txt")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// scanNames runs the TUI with settings to its end and returns the result
// names of its JSONL output file, sorted, and the model.
func scanNames(t *testing.T, opts Options, out string) ([]string, Model) {
	t.Helper()
	var m tea.Model = New(opts)
	m, _ = m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	start := keyCtrlR
	var cmd tea.Cmd
	if opts.Resume != nil {
		cmd = m.Init()
	} else {
		m, cmd = m.Update(start)
	}
	model := drive(t, m.(Model), cmd)
	data, err := os.ReadFile(out) //nolint:gosec // the test's own file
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
	return names, model
}

// TestTUISaveProgressAndResume covers #609 in the TUI: a scan Max Duration
// stopped offers "p save progress", and a TUI started with that state's
// target as Options.Resume (what -tui -resume passes) sends the stopped
// part's results again and scans the rest, ending with what an
// uninterrupted scan finds. A finished scan offers nothing to save.
func TestTUISaveProgressAndResume(t *testing.T) {
	redirectConfig(t)
	dir := t.TempDir()
	wl := progressWords(t)
	settings := func(out string) map[string]string {
		return map[string]string{"w": wl, "simulate": "true", "hit-rate": "30", "type": "A", "o": out, "format": "jsonl"}
	}

	whole := filepath.Join(dir, "whole.jsonl")
	want, done := scanNames(t, Options{Version: "test", Domain: "example.com", Seed: 9, Settings: settings(whole)}, whole)
	if done.progress != nil || strings.Contains(done.View().Content, "save progress") {
		t.Error("a finished scan offers to save its progress")
	}

	part := filepath.Join(dir, "part.jsonl")
	state := filepath.Join(dir, "state.json")
	s := settings(part)
	s["rate"], s["max-duration"] = "100", "300ms"
	stoppedNames, stopped := scanNames(t, Options{Version: "test", Domain: "example.com", Seed: 9, StateFile: state, Settings: s}, part)
	if stopped.progress == nil || !strings.Contains(stopped.View().Content, "p save progress") {
		t.Fatalf("a scan Max Duration stopped offers no progress to save\n%s", stopped.View().Content)
	}
	next, _ := stopped.Update(tea.KeyPressMsg{Code: 'p', Text: "p"})
	if !strings.Contains(strings.Join(next.(Model).scanView.messages, "\n"), "Saved progress to "+state) {
		t.Errorf("no line says where the progress went: %q", next.(Model).scanView.messages)
	}
	var st stateFile
	data, err := os.ReadFile(state) //nolint:gosec // the test's own file
	if err != nil {
		t.Fatal(err)
	}
	// RootDone may be 0: it counts the settled entries from the first one on,
	// and with many in flight the first may not have settled yet.
	if err := json.Unmarshal(data, &st); err != nil || len(st.Targets) != 1 || len(st.Targets[0].Results) == 0 {
		t.Fatalf("state %s (err %v)", data, err)
	}
	if !slices.Contains(st.Args, "-seed") || st.Args[len(st.Args)-1] != "example.com" || st.Inputs[wl] == "" {
		t.Errorf("state args %q, inputs %v: want the seed, the domain last and the wordlist's digest", st.Args, st.Inputs)
	}

	// The form remembers the stopped scan's Rate and Max Duration
	// (last.json), which the resume must not take over: its form is the
	// state's, over the defaults.
	resumed := filepath.Join(dir, "resumed.jsonl")
	got, end := scanNames(t, Options{Version: "test", Domain: "example.com", Seed: 9, Settings: settings(resumed), Resume: &st.Targets[0]}, resumed)
	if !slices.Equal(got, want) {
		t.Errorf("stopped (%d names) and resumed gave %d names, uninterrupted %d:\n got %v\nwant %v", len(stoppedNames), len(got), len(want), got, want)
	}
	if len(stoppedNames) >= len(want) {
		t.Errorf("the scan was not stopped early: %d of %d names", len(stoppedNames), len(want))
	}
	if f := end.final.Stats.Found; f != int64(len(want)) {
		t.Errorf("the resumed scan counts %d found, want %d", f, len(want))
	}
}

// TestFormArgs covers #609: the saved state's command line names every form
// field as its flag, toggles as true or false, leaves out a gated field
// whose toggle is off, and ends with the domain.
func TestFormArgs(t *testing.T) {
	c := savedConfig{Wordlist: "w.txt", Simulate: true, HitRate: 30, Recursive: false, Depth: 3, Types: "A", Concurrency: 10}
	args := formArgs(c, "example.com", 42)
	joined := strings.Join(args, " ")
	for _, want := range []string{"-w w.txt", "-simulate=true", "-hit-rate 30", "-type A", "-t 10", "-recursive=false", "-seed 42", "-- example.com"} {
		if !strings.Contains(joined, want) {
			t.Errorf("args %q lack %q", joined, want)
		}
	}
	if strings.Contains(joined, "-depth") {
		t.Errorf("args %q have -depth, whose Recursive toggle is off", joined)
	}
}
