package tui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// TestFollowRecordsSources covers #494: a name a found name's records
// named is saved with source records and counted as records_found, with
// Follow Records alone and with Permute on.
func TestFollowRecordsSources(t *testing.T) {
	redirectConfig(t)
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch q.Name {
		case "example.com":
			return dnstest.Reply{}
		case "app.example.com":
			return dnstest.Reply{CNAME: "lb-7.int.example.com", A: []string{"192.0.2.7"}}
		case "lb-7.int.example.com":
			return dnstest.Reply{A: []string{"192.0.2.7"}}
		}
		return dnstest.NXDomain
	})
	for _, permute := range []bool{false, true} {
		dir := t.TempDir()
		wl, out := filepath.Join(dir, "wl.txt"), filepath.Join(dir, "out.jsonl")
		if err := os.WriteFile(wl, []byte("app\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		m := New(Options{Version: "test"})
		sized, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
		m = sized.(Model)
		for f, v := range map[int]string{
			fieldDomain: "example.com", fieldWordlist: wl, fieldDNSServer: srv.Addr,
			fieldTypes: "A,CNAME", fieldOutput: out, fieldFormat: "jsonl",
		} {
			m.form.inputs[f].SetValue(v)
		}
		m.form.toggles[fieldFollowRecords], m.form.toggles[fieldPermute] = true, permute
		next, load := m.Update(keyCtrlR)
		m = next.(Model)
		if m.form.err != "" || load == nil {
			t.Fatalf("permute %v: ctrl+r: error %q, load started %v", permute, m.form.err, load != nil)
		}
		next, listen := m.Update(load())
		m = drive(t, next.(Model), listen)
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		sources := map[string][]string{}
		for _, line := range lines[:len(lines)-1] {
			var r output.Result
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				t.Fatalf("result line %q: %v", line, err)
			}
			sources[r.Subdomain] = r.Sources
		}
		var summary output.Summary
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &summary); err != nil || len(summary.Targets) != 1 {
			t.Fatalf("no report (err %v): %s", err, lines[len(lines)-1])
		}
		if got := sources["lb-7.int.example.com"]; !slices.Equal(got, candidates.FromRecords) {
			t.Errorf("permute %v: sources of lb-7.int = %v, want [records] (results: %v)", permute, got, sources)
		}
		if got := sources["app.example.com"]; !slices.Equal(got, candidates.FromWordlist) {
			t.Errorf("permute %v: sources of app = %v, want [wordlist]", permute, got)
		}
		if got := summary.Targets[0].RecordsFound; got != 1 {
			t.Errorf("permute %v: records_found = %d, want 1", permute, got)
		}
	}
}

// TestRecordFollowedInLaterPass covers #494 for a followed result found
// after the main pass: it keeps source records, not the pass's own.
func TestRecordFollowedInLaterPass(t *testing.T) {
	for _, stage := range []scanStage{stagePermute, stagePTR} {
		m := Model{scanView: newScanViewModel(120, 40, false), foundBy: map[string]int{}}
		m.scanView.stage = stage
		m.record(scan.Result{Subdomain: "lb-7.int.example.com"}, true)
		if m.foundBy[candidates.Records] != 1 || len(m.foundBy) != 1 {
			t.Errorf("stage %v: foundBy %v, want only records", stage, m.foundBy)
		}
	}
}
