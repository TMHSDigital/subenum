package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// The sources' names reach the scan as Extra, after the wordlist's entries,
// instead of in a copy of the whole wordlist, as on the command line (#365,
// #472).
func TestSourceNamesKeptApartFromWordlist(t *testing.T) {
	redirectConfig(t)
	srv := dnstest.Start(t, func(dnstest.Query) dnstest.Reply { return dnstest.NXDomain })
	urls, _ := sourceServers(t)
	wl := filepath.Join(t.TempDir(), "wl.txt")
	if err := os.WriteFile(wl, []byte("www\nmail\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := New(Options{Version: "test", SourceURLs: urls})
	for f, v := range map[int]string{
		fieldDomain: "example.com", fieldWordlist: wl, fieldSources: "ct,wayback", fieldDNSServer: srv.Addr, fieldTypes: "A",
	} {
		m.form.inputs[f].SetValue(v)
	}
	_, load := m.Update(keyCtrlR)
	if load == nil {
		t.Fatalf("ctrl+r started no load: %q", m.form.err)
	}
	loaded, ok := load().(wordlistLoadedMsg)
	if !ok {
		t.Fatal("the load did not return a wordlistLoadedMsg")
	}
	if !slices.Equal(loaded.entries, []string{"www", "mail"}) {
		t.Errorf("entries = %v, want the wordlist's only", loaded.entries)
	}
	extra := slices.Sorted(slices.Values(loaded.extra))
	if !slices.Equal(extra, []string{"legacy-billing", "old-shop"}) {
		t.Errorf("extra = %v, want the sources' new names", loaded.extra)
	}
}

// The permutation pass says when its candidates stopped at MaxPermutations,
// as the command line does (#472).
func TestPermutationCappedNotice(t *testing.T) {
	found := make([]string, candidates.MaxPermutations/90+100)
	for i := range found {
		found[i] = fmt.Sprintf("h%06d.example.com", i)
	}
	msg, ok := permutationCmd("example.com", nil, nil, found, nil)().(permutationReadyMsg)
	if !ok || !msg.capped || len(msg.candidates) != candidates.MaxPermutations {
		t.Fatalf("capped %v with %d candidates; want capped at %d", msg.capped, len(msg.candidates), candidates.MaxPermutations)
	}

	m := New(Options{Version: "test"})
	m.vals.Options = scan.Options{Config: scan.Config{Domain: "example.com", Simulate: true, Concurrency: 1, Timeout: time.Second, Attempts: 1}}
	m.scanView = newScanViewModel(120, 40, true)
	main := scan.Event{Kind: scan.EventDone}
	m.scanView.main = &main
	next, _ := m.beginPermutation(permutationReadyMsg{seeds: msg.seeds, candidates: []string{"a-dev"}, capped: true})
	got := next.(Model)
	if got.cancel != nil {
		got.cancel()
	}
	notices := strings.Join(got.scanView.messages, "\n")
	if !strings.Contains(notices, fmt.Sprintf("give more than %d candidates", candidates.MaxPermutations)) {
		t.Errorf("no capped notice in:\n%s", notices)
	}
}

// The Service Names toggle adds -srv's names after the wordlist's entries,
// attributed to "srv", and needs SRV among the record types, as on the
// command line (#419, #476).
func TestServiceNamesToggle(t *testing.T) {
	redirectConfig(t)
	wl := filepath.Join(t.TempDir(), "wl.txt")
	if err := os.WriteFile(wl, []byte("www\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := New(Options{Version: "test"})
	for f, v := range map[int]string{fieldDomain: "example.com", fieldWordlist: wl, fieldTypes: "A,SRV"} {
		m.form.inputs[f].SetValue(v)
	}
	m.form.toggles[fieldSimulate], m.form.toggles[fieldSRV] = true, true
	_, load := m.Update(keyCtrlR)
	if load == nil {
		t.Fatalf("ctrl+r started no load: %q", m.form.err)
	}
	loaded, ok := load().(wordlistLoadedMsg)
	if !ok {
		t.Fatal("the load did not return a wordlistLoadedMsg")
	}
	names := candidates.ServiceNames()
	if !slices.Equal(loaded.entries, []string{"www"}) || !slices.Equal(loaded.extra, names) || loaded.srvAdded != len(names) {
		t.Errorf("entries %v, %d extra names, %d added; want www and the %d service names", loaded.entries, len(loaded.extra), loaded.srvAdded, len(names))
	}
	if got := loaded.cands.SourcesOf(names[0] + ".example.com"); !slices.Equal(got, []string{candidates.SRV}) {
		t.Errorf("sources of %s = %v, want [srv]", names[0], got)
	}

	m.form.inputs[fieldTypes].SetValue("A")
	if _, errStr := m.form.validate(); !strings.Contains(errStr, "Service Names needs SRV") {
		t.Errorf("Service Names without SRV: error %q", errStr)
	}
}

// TestNoWordlistScan covers #527: with No Wordlist the scan tests only the
// service names, and runs to the end.
func TestNoWordlistScan(t *testing.T) {
	redirectConfig(t)
	vals := formValues{
		Options: scan.Options{Config: scan.Config{
			Domain: "example.com", DNSServer: "8.8.8.8:53", Concurrency: 4, Timeout: time.Second, Attempts: 1,
			HitRate: 100, Types: []string{"A", "SRV"}, Depth: 1, Simulate: true,
		}},
		noWordlist: true, srv: true,
	}
	loaded := loadWordlistCmd(t.Context(), vals, Options{})().(wordlistLoadedMsg)
	names := candidates.ServiceNames()
	if len(loaded.entries) != 0 || !slices.Equal(loaded.extra, names) {
		t.Fatalf("%d entries, %d extra names; want only the %d service names", len(loaded.entries), len(loaded.extra), len(names))
	}
	next, listen := Model{state: stateForm, form: newFormModel(savedConfig{})}.Update(loaded)
	m := drive(t, next.(Model), listen)
	if sv := m.scanView; !sv.done || sv.failed() || sv.total != int64(len(names)) {
		t.Errorf("done %v, failed %v, total %d; want the %d service names tested", sv.done, sv.failed(), sv.total, len(names))
	}
}
