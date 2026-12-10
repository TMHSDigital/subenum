package tui

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// found is a plain engine result, as the TUI writes it.
func found(name string, records []dns.Record) output.Result {
	return output.Result{Result: scan.Result{Subdomain: name, Records: records}}
}

// TestLoadWordlistFile covers #411: a wordlist file is streamed through the
// same preparation as the CLI's -w: comments, duplicates and the target's own
// suffix handled, invalid lines counted.
func TestLoadWordlistFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wl.txt")
	if err := os.WriteFile(path, []byte("# comment\nWWW\nwww\napi.example.com\nbad_label!\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vals := formValues{wordlist: path}
	vals.Domain = "example.com"
	entries, skipped, err := loadWordlist(vals, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(entries, ",") != "www,api" || skipped != 1 {
		t.Errorf("entries %v, skipped %d; want [www api] and 1", entries, skipped)
	}
	vals.wordlist = filepath.Join(t.TempDir(), "missing.txt")
	if _, _, err := loadWordlist(vals, Options{}); err == nil {
		t.Error("a missing wordlist file was not an error")
	}
}

// TestSummaryHasPoolResolvers covers #367: a scan with a resolver pool
// reports each resolver's accounting in its summary, as the CLI's -r does,
// and one without a pool reports none.
func TestSummaryHasPoolResolvers(t *testing.T) {
	m := Model{scanView: newScanViewModel(120, 40, false), vals: formValues{Options: scan.Options{Config: scan.Config{Domain: "example.com"}}}}
	if r := m.summary(scan.Event{Kind: scan.EventDone}).Resolvers; r != nil {
		t.Errorf("no pool: resolvers = %+v, want none", r)
	}
	m.pool = dns.NewPool([]string{"192.0.2.1:53", "192.0.2.2:53"}, time.Second)
	if r := m.summary(scan.Event{Kind: scan.EventDone}).Resolvers; len(r) != 2 {
		t.Errorf("pool of two: resolvers = %+v, want two", r)
	}
}

// TestListenForEventsHandlesEveryKind covers #165: every engine event kind,
// and one the TUI does not know, becomes a message, and an unknown kind
// re-arms the listener instead of stalling the scan.
func TestListenForEventsHandlesEveryKind(t *testing.T) {
	unknown := scan.EventDone + 1
	for k := scan.EventResult; k <= unknown; k++ {
		events := make(chan scan.Event, 1)
		events <- scan.Event{Kind: k}
		if msg := listenForEvents(events)(); msg == nil {
			t.Errorf("event kind %d produced no message", k)
		}
	}

	events := make(chan scan.Event, 2)
	events <- scan.Event{Kind: unknown}
	events <- scan.Event{Kind: scan.EventDone}
	m := Model{state: stateScan, events: events, scanView: newScanViewModel(80, 24, false)}
	_, cmd := m.Update(listenForEvents(events)())
	if cmd == nil {
		t.Fatal("an unknown event kind did not re-arm the listener")
	}
	if len(events) != 1 {
		t.Fatalf("%d events left, want the EventDone still queued", len(events))
	}
}

// TestFinalizeOutputGatesStructuredOutput locks in the TUI's replication of the
// CLI contract: structured output is finalized only on the success path
// (EventDone -> finalizeOutput(true)). The early-error path
// (stopped EventDone -> finalizeOutput(false)) must not emit an empty JSON array, the
// bug fixed once for the CLI in main.run, and must leave an existing results
// file untouched (#52).
func TestFinalizeOutputGatesStructuredOutput(t *testing.T) {
	mkModel := func(t *testing.T, path string) *Model {
		t.Helper()
		f, err := output.CreateFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return &Model{
			out:     output.NewFile(f.Writer, false, output.FormatJSON),
			outFile: f,
		}
	}
	dir := t.TempDir()

	// Success path: finalize(true) emits the buffered JSON array.
	path := filepath.Join(dir, "ok.json")
	m := mkModel(t, path)
	m.out.Emit(found("a.example.com", []dns.Record{{Type: "A", Value: "1.2.3.4"}}))
	if err := m.finalizeOutput(true); err != nil {
		t.Fatalf("finalizeOutput: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "a.example.com") {
		t.Errorf("expected JSON output after finalize(true), got %q", data)
	}
	if m.out != nil || m.outFile != nil {
		t.Error("finalizeOutput should clear the output handles")
	}

	// Error path: finalize(false) discards the run and keeps the old file.
	path2 := filepath.Join(dir, "prev.json")
	if err := os.WriteFile(path2, []byte("PREVIOUS RESULTS"), 0o644); err != nil {
		t.Fatal(err)
	}
	m2 := mkModel(t, path2)
	m2.out.Emit(found("b.example.com", nil))
	if err := m2.finalizeOutput(false); err != nil {
		t.Fatalf("finalizeOutput: %v", err)
	}
	data2, err := os.ReadFile(path2)
	if err != nil {
		t.Fatal(err)
	}
	if string(data2) != "PREVIOUS RESULTS" {
		t.Errorf("existing file changed after finalize(false): %q", data2)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*.tmp")); len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

// TestFinalizeOutputNoFile is a no-op safety check: finalizing when no output
// file is configured must not panic.
func TestFinalizeOutputNoFile(t *testing.T) {
	m := &Model{}
	if err := m.finalizeOutput(true); err != nil {
		t.Fatalf("finalizeOutput: %v", err)
	}
	if err := m.finalizeOutput(false); err != nil {
		t.Fatalf("finalizeOutput: %v", err)
	}
}

// TestCtrlCAfterDoneQuits covers #43: Ctrl+C on a finished scan quits instead
// of relabelling it "Aborted".
func TestCtrlCAfterDoneQuits(t *testing.T) {
	m := Model{state: stateScan, scanView: newScanViewModel(80, 24, false)}
	m.scanView.done = true
	next, cmd := m.updateScan(keyCtrlC)
	if cmd == nil {
		t.Fatal("expected a quit command")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatal("ctrl+c after done did not quit")
	}
	if next.(Model).scanView.aborted {
		t.Error("finished scan was relabelled as aborted")
	}
}

// TestFilterTypingDoesNotQuit covers #221: while the result filter is being
// typed, q is a letter, not quit; after enter, q quits a finished scan again.
func TestFilterTypingDoesNotQuit(t *testing.T) {
	var m tea.Model = Model{state: stateScan, scanView: newScanViewModel(80, 24, false)}
	sv := m.(Model).scanView
	sv.done = true
	m = Model{state: stateScan, scanView: sv}
	for _, k := range []string{"/", "q"} {
		var cmd tea.Cmd
		m, cmd = m.(Model).updateScan(typeText(k))
		if cmd != nil {
			t.Fatalf("key %q returned a command while typing the filter", k)
		}
	}
	if f := m.(Model).scanView.filter; f != "q" {
		t.Fatalf("filter = %q, want q", f)
	}
	m, _ = m.(Model).updateScan(keyEnter)
	if _, cmd := m.(Model).updateScan(typeText("q")); cmd == nil {
		t.Error("q after enter did not quit the finished scan")
	}
}

// TestFinalizeOutputReportsCloseError covers #30 for the TUI: a failure to
// complete the results file is returned instead of being discarded.
func TestFinalizeOutputReportsCloseError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.txt")
	f, err := output.CreateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	m := &Model{out: output.NewFile(f.Writer, false, output.FormatText), outFile: f}
	m.out.Emit(found("a.example.com", nil))
	// Put a non-empty directory where the results file goes, so the final
	// rename into place fails.
	if err := os.MkdirAll(filepath.Join(path, "blocker"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := m.finalizeOutput(true); err == nil {
		t.Fatal("finalizeOutput returned nil although the results file could not be written")
	}
}

// TestOutputFileFailureSetsExitCode covers #155: when the results file cannot
// be written, the TUI exits 1 like the CLI does, even though the scan itself
// succeeded.
func TestOutputFileFailureSetsExitCode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.txt")
	f, err := output.CreateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	m := Model{out: output.NewFile(f.Writer, false, output.FormatText), outFile: f}
	m.out.Emit(found("a.example.com", nil))
	// Put a non-empty directory where the results file goes, so the final
	// rename into place fails.
	if err := os.MkdirAll(filepath.Join(path, "blocker"), 0o755); err != nil {
		t.Fatal(err)
	}
	m.reportOutputErr(m.finalizeOutput(true))
	if code := exitCode(m); code != 1 {
		t.Fatalf("exit code = %d, want 1 after an output-file failure", code)
	}
	if !strings.Contains(m.scanView.View(), "output file incomplete") {
		t.Errorf("scan view does not report the incomplete results file: %s", m.scanView.View())
	}
	// A run without an output-file failure still exits 0.
	if code := exitCode(Model{}); code != 0 {
		t.Errorf("exit code = %d, want 0 without an output-file failure", code)
	}
}

// TestValidateRejectsStdinWordlist covers #55: "-" would read the stdin that
// Bubble Tea owns and freeze the UI.
func TestValidateRejectsStdinWordlist(t *testing.T) {
	m := newFormModel(savedConfig{})
	m.inputs[fieldDomain].SetValue("example.com")
	m.inputs[fieldWordlist].SetValue("-")
	if _, errStr := m.validate(); !strings.Contains(errStr, "standard input") {
		t.Fatalf("validate() error = %q, want a standard-input rejection", errStr)
	}
}

// TestRunLoadsWordlistAsync covers #55: ctrl+r returns immediately with the
// wordlist load deferred to a tea.Cmd, and the loaded message starts the scan.
func TestRunLoadsWordlistAsync(t *testing.T) {
	redirectConfig(t) // beginScan saves the form values
	wl := filepath.Join(t.TempDir(), "wl.txt")
	if err := os.WriteFile(wl, []byte("www\nmail\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := Model{state: stateForm, form: newFormModel(savedConfig{})}
	m.form.inputs[fieldDomain].SetValue("example.com")
	m.form.inputs[fieldWordlist].SetValue(wl)
	m.form.inputs[fieldOutput].SetValue("") // no output file
	m.form.toggles[fieldSimulate] = true    // simulate: the started scan sends no DNS traffic

	next, cmd := m.updateForm(keyCtrlR)
	nm := next.(Model)
	if nm.form.err != "" {
		t.Fatalf("form error: %s", nm.form.err)
	}
	if !nm.form.loading || nm.state != stateForm || cmd == nil {
		t.Fatalf("loading=%v state=%v cmd=%v, want a pending load on the form", nm.form.loading, nm.state, cmd != nil)
	}
	if !strings.Contains(nm.form.View(), "Loading wordlist") {
		t.Error("form does not show the loading state")
	}
	// A second ctrl+r while loading is ignored.
	if _, again := nm.updateForm(keyCtrlR); again != nil {
		t.Error("ctrl+r during load started a second load")
	}

	loaded, ok := cmd().(wordlistLoadedMsg)
	if !ok || loaded.err != nil || len(loaded.entries) != 2 {
		t.Fatalf("load result = %+v", loaded)
	}
	started, _ := nm.updateForm(loaded)
	sm := started.(Model)
	defer sm.cancel()
	if sm.state != stateScan || sm.form.loading {
		t.Fatalf("state=%v loading=%v after load, want the scan screen", sm.state, sm.form.loading)
	}
}

// TestEmptyWordlistUsesBundledList covers #288: an installed binary has no
// examples/sample_wordlist.txt beside it, so an empty Wordlist field must scan
// with the bundled list, the way a missing -w does for the CLI.
func TestEmptyWordlistUsesBundledList(t *testing.T) {
	redirectConfig(t) // beginScan saves the form values
	m := Model{state: stateForm, form: newFormModel(savedConfig{})}
	m.form.inputs[fieldDomain].SetValue("example.com")
	m.form.inputs[fieldWordlist].SetValue("")
	m.form.inputs[fieldOutput].SetValue("") // no output file
	m.form.toggles[fieldSimulate] = true    // simulate: the started scan sends no DNS traffic

	next, cmd := m.updateForm(keyCtrlR)
	nm := next.(Model)
	if nm.form.err != "" {
		t.Fatalf("form error: %s", nm.form.err)
	}
	if cmd == nil {
		t.Fatal("ctrl+r with an empty wordlist field did not start a load")
	}
	loaded, ok := cmd().(wordlistLoadedMsg)
	if !ok || loaded.err != nil {
		t.Fatalf("load result = %+v, want the bundled list", loaded)
	}
	if len(loaded.entries) < 1000 {
		t.Fatalf("loaded %d entries, want the bundled top-5000 list", len(loaded.entries))
	}
	started, _ := nm.updateForm(loaded)
	sm := started.(Model)
	defer sm.cancel()
	if sm.state != stateScan {
		t.Fatalf("state=%v after load, want the scan screen", sm.state)
	}
	if !strings.Contains(sm.scanView.View(), "bundled top-5000 list") {
		t.Error("scan view does not say which wordlist ran")
	}
}

// TestPoolErrorStaysOnForm covers #195: a resolver pool file that cannot be
// used is reported on the form instead of starting the scan.
func TestPoolErrorStaysOnForm(t *testing.T) {
	m := Model{state: stateForm, form: newFormModel(savedConfig{})}
	m.form.loading = true
	next, _ := m.updateForm(wordlistLoadedMsg{entries: []string{"www"}, poolErr: errors.New("cannot read resolver pool: missing")})
	nm := next.(Model)
	if nm.state != stateForm || nm.form.loading || !strings.Contains(nm.form.err, "cannot read resolver pool") {
		t.Fatalf("state=%v loading=%v err=%q, want the pool error on the form", nm.state, nm.form.loading, nm.form.err)
	}
}

// TestScanFailureStatusAndExitCode covers #55: a scan that ends with an error
// shows "Failed", not "Aborted", and the TUI exits non-zero.
// TestScanStatusShowsETA covers #191: the status bar shows the same time
// estimate as the CLI progress line, once it has warmed up.
func TestScanStatusShowsETA(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	sv := newScanViewModel(120, 40, false)
	sv.eta = &output.ETA{Now: func() time.Time { return now }}
	for i := int64(0); i <= 6; i++ {
		if i == 1 && strings.Contains(sv.View(), "ETA") {
			t.Errorf("ETA shown during warm-up:\n%s", sv.View())
		}
		sv, _ = sv.Update(eventMsg{scan.Event{Kind: scan.EventProgress, Processed: i * 10, Total: 1000}})
		now = now.Add(time.Second)
	}
	if !strings.Contains(sv.View(), "ETA 1m34s") {
		t.Errorf("status bar without the ETA:\n%s", sv.View())
	}
}

func TestScanFailureStatusAndExitCode(t *testing.T) {
	update := func(sv scanViewModel, msgs ...tea.Msg) scanViewModel {
		for _, msg := range msgs {
			sv, _ = sv.Update(msg)
		}
		return sv
	}

	// Preflight failure: error, then the channel closes without EventDone.
	sv := update(newScanViewModel(120, 40, false), eventMsg{scan.Event{Kind: scan.EventError, Fatal: true, Message: "resolver failed preflight"}}, eventMsg{scan.Event{Kind: scan.EventDone, Stopped: true, Failed: true}})
	if !sv.failed() || !strings.Contains(sv.View(), "Failed: resolver failed preflight") || strings.Contains(sv.View(), "Aborted") {
		t.Errorf("preflight failure not shown as Failed:\n%s", sv.View())
	}
	if code := exitCode(Model{scanView: sv}); code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}

	// Reliability warning under -no-abort with a finished scan is not a
	// failure: the engine sends it without Fatal, and EventDone without Failed.
	nv := newScanViewModel(120, 40, false)
	nv = update(nv, eventMsg{scan.Event{Kind: scan.EventError, Message: "warning: 30% failed"}}, eventMsg{scan.Event{Kind: scan.EventDone, Processed: 5, Total: 5}})
	if nv.failed() || exitCode(Model{scanView: nv}) != 0 {
		t.Error("-no-abort warning counted as a failure")
	}
	if v := nv.View(); !strings.Contains(v, "⚠ warning: 30% failed") || strings.Contains(v, "✗") || nv.errText != "" {
		t.Errorf("-no-abort warning shown as an error (errText %q):\n%s", nv.errText, v)
	}

	// A user abort stays "Aborted" and exits 0.
	av := newScanViewModel(120, 40, false)
	av.aborted = true
	av = update(av, eventMsg{scan.Event{Kind: scan.EventDone, Processed: 1, Total: 5}})
	if av.failed() || !strings.Contains(av.View(), "Aborted") || exitCode(Model{scanView: av}) != 0 {
		t.Errorf("user abort mis-rendered:\n%s", av.View())
	}

	// A completed scan whose results file failed to write exits 1, as the
	// CLI does (#155).
	om := Model{scanView: update(newScanViewModel(120, 40, false), eventMsg{scan.Event{Kind: scan.EventDone, Processed: 5, Total: 5}})}
	om.reportOutputErr(errors.New("disk full"))
	if code := exitCode(om); code != 1 {
		t.Errorf("output file error: exit code = %d, want 1", code)
	}
}
