package tui

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// TestHostsAndTargetsFields covers #531 on the form: Domain takes a comma
// list or @file, normalized and without duplicates; a Hosts File cannot be
// used with a Wordlist, No Wordlist or Recursive; and both are remembered.
func TestHostsAndTargetsFields(t *testing.T) {
	redirectConfig(t)
	dir := t.TempDir()
	list := filepath.Join(dir, "domains.txt")
	if err := os.WriteFile(list, []byte("# scope\nExample.com\nexample.org.\nexample.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for raw, want := range map[string][]string{
		"example.com":                     {"example.com"},
		"Example.com , example.org, ,":    {"example.com", "example.org"},
		"example.com,https://example.com": {"example.com"},
		"@" + list:                        {"example.com", "example.org"},
	} {
		if got, errStr := formTargets(raw); errStr != "" || !slices.Equal(got, want) {
			t.Errorf("formTargets(%q) = %q, %q; want %q", raw, got, errStr, want)
		}
	}
	for _, raw := range []string{"example.com,not a domain", "@" + list + ".missing", "@", " , "} {
		if _, errStr := formTargets(raw); errStr == "" {
			t.Errorf("formTargets(%q): no error", raw)
		}
	}

	m := newFormModel(savedConfig{})
	m.inputs[fieldDomain].SetValue("example.com, example.org")
	m.inputs[fieldHosts].SetValue("hosts.txt")
	vals, errStr := m.validate()
	if errStr != "" || vals.Domain != "example.com" || !slices.Equal(vals.targets, []string{"example.com", "example.org"}) || vals.hosts != "hosts.txt" {
		t.Fatalf("validate: %q, domain %q, targets %q, hosts %q", errStr, vals.Domain, vals.targets, vals.hosts)
	}
	if vals.saved.Domain != "example.com,example.org" || vals.saved.Hosts != "hosts.txt" {
		t.Errorf("saved domain %q, hosts %q", vals.saved.Domain, vals.saved.Hosts)
	}
	for field, want := range map[int]string{fieldWordlist: "either a Wordlist or a Hosts File", fieldNoWordlist: "No Wordlist cannot", fieldRecursive: "Recursive cannot"} {
		c := newFormModel(vals.saved)
		if field == fieldWordlist {
			c.inputs[field].SetValue("words.txt")
		} else {
			c.toggles[field] = true
		}
		if _, errStr := c.validate(); !strings.Contains(errStr, want) {
			t.Errorf("Hosts File with field %d: %q, want %q", field, errStr, want)
		}
	}
}

// TestSeveralTargetsScan covers #531 end to end: the TUI scans each target
// in turn, a Hosts File's names under the target they belong to, keeps the
// earlier targets' results on screen, writes one results file with the
// target column, and reports every target.
func TestSeveralTargetsScan(t *testing.T) {
	redirectConfig(t)
	dir := t.TempDir()
	hosts := filepath.Join(dir, "hosts.txt")
	if err := os.WriteFile(hosts, []byte("www.example.com\napi.example.com\nmail.example.org\nother.example.net\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, stats := filepath.Join(dir, "out.jsonl"), filepath.Join(dir, "run.json")
	vals := formValues{
		Options: scan.Options{Config: scan.Config{
			Domain: "example.com", DNSServer: "8.8.8.8:53", Concurrency: 4, Timeout: time.Second, Attempts: 1,
			HitRate: 100, Types: []string{"A"}, Depth: 1, Simulate: true,
		}},
		hosts: hosts, targets: []string{"example.com", "example.org"},
		outputFile: out, format: output.FormatJSONL, statsFile: stats,
	}
	loaded := loadWordlistCmd(t.Context(), vals, Options{})().(wordlistLoadedMsg)
	if !slices.Equal(loaded.entries, []string{"www", "api"}) && !slices.Equal(loaded.entries, []string{"api", "www"}) {
		t.Fatalf("first target's entries %q; want www and api", loaded.entries)
	}
	next, listen := Model{state: stateForm, form: newFormModel(savedConfig{})}.Update(loaded)
	m := drive(t, next.(Model), listen)
	sv := m.scanView
	if !sv.done || sv.failed() || m.anyFailed || m.ti != 1 || len(sv.results) != 3 {
		t.Fatalf("done %v, failed %v/%v, target %d, %d results on screen; want both targets and 3 results", sv.done, sv.failed(), m.anyFailed, m.ti, len(sv.results))
	}
	if !strings.Contains(sv.View(), "example.org (2 of 2)") {
		t.Errorf("the header does not name the second target:\n%s", sv.View())
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"target":"example.com"`, `"target":"example.org"`, `"mail.example.org"`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("results file lacks %s:\n%s", want, data)
		}
	}
	report, err := os.ReadFile(stats)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(report), `"example.com"`) || !strings.Contains(string(report), `"example.org"`) {
		t.Errorf("the report does not cover both targets:\n%s", report)
	}
}
