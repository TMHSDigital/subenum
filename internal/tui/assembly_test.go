package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/dnsserver"
	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/internal/labzone"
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

// TestLabScenario covers #528: choosing a lab fixes the domain and rules out
// Simulate, DNS Server, Resolver Pool and Sources; the scan runs against the
// lab's own server with the lab wordlist, shows LAB MODE on the form and the
// scan screen, and the server is shut down when the scan is left.
func TestLabScenario(t *testing.T) {
	redirectConfig(t)
	zone, err := labzone.Load(filepath.Join("..", "..", "examples", "labs", "lab1-first-scan.zone"))
	if err != nil {
		t.Fatal(err)
	}
	var started, stopped int
	opts := Options{
		Version:  "test",
		Labs:     []string{"lab1-first-scan", "lab2-wildcard"},
		LabWords: "www\nmail\nnope\n",
		StartLab: func(string) (string, func(), error) {
			srv, err := dnsserver.Listen(dnsserver.Options{}, zone.Handler([]string{labDomain}))
			if err != nil {
				return "", nil, err
			}
			started++
			return srv.Addr, func() { stopped++; srv.Close() }, nil
		},
	}
	m := New(opts)
	m.form.inputs[fieldDomain].SetValue("example.com")
	m.form.inputs[fieldSources].SetValue("bogus") // ruled out, so not parsed
	m.form.toggles[fieldSimulate] = true
	m.form.focus = fieldLab
	for _, k := range []tea.KeyPressMsg{keySpace, keySpace, keyLeft} {
		m.form, _ = m.form.Update(k)
	}
	if got := m.form.lab(); got != "lab1-first-scan" {
		t.Fatalf("after space, space, left: lab %q", got)
	}
	view := strings.Join(m.form.rows(), "\n") + m.form.footer()
	for _, want := range []string{"lab.example (set by Lab Scenario)", "DNS Server:           (off in lab mode)", "LAB MODE"} {
		if !strings.Contains(view, want) {
			t.Errorf("form lacks %q:\n%s", want, view)
		}
	}
	vals, errStr := m.form.validate()
	if errStr != "" || vals.Domain != labDomain || vals.Simulate || len(vals.sources) != 0 || vals.saved.Domain != "example.com" || vals.saved.Lab != "lab1-first-scan" {
		t.Fatalf("validate: %q, domain %s, simulate %v, sources %v, saved %+v", errStr, vals.Domain, vals.Simulate, vals.sources, vals.saved)
	}

	_, load := m.Update(keyCtrlR)
	if load == nil {
		t.Fatalf("ctrl+r started no load: %q", m.form.err)
	}
	loaded := load().(wordlistLoadedMsg)
	if !slices.Equal(loaded.entries, []string{"www", "mail", "nope"}) || loaded.cfg.ZoneServer == "" || loaded.cfg.DNSServer != loaded.cfg.ZoneServer {
		t.Fatalf("entries %v, DNS server %q, zone server %q", loaded.entries, loaded.cfg.DNSServer, loaded.cfg.ZoneServer)
	}
	next, listen := m.Update(loaded)
	done := drive(t, next.(Model), listen)
	sv := done.scanView
	if !sv.done || sv.failed() || sv.found != 2 || !strings.Contains(sv.View(), "LAB lab1-first-scan") {
		t.Errorf("done %v, failed %v, found %d; want www and mail found in lab mode:\n%s", sv.done, sv.failed(), sv.found, sv.View())
	}
	if started != 1 || stopped != 0 {
		t.Errorf("during the scan: started %d, stopped %d", started, stopped)
	}
	back, _ := done.Update(tea.KeyPressMsg{Code: 'r', Text: "r"})
	if stopped != 1 || back.(Model).form.lab() != "lab1-first-scan" || len(back.(Model).form.labs) != 2 {
		t.Errorf("after r: stopped %d, lab %q", stopped, back.(Model).form.lab())
	}

	// A scenario this build does not have is refused on the form.
	m.form.inputs[fieldLab].SetValue("lab99")
	if _, errStr := m.form.validate(); !strings.Contains(errStr, "not a built-in scenario") {
		t.Errorf("unknown lab: %q", errStr)
	}
}
