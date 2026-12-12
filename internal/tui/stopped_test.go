package tui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// TestStoppedTargetIsUnreliable covers #575: a target whose scan stopped
// before testing anything (here a wildcard zone without Force) is reported
// unreliable with its error, not "complete, all 0 lookups got a definitive
// answer", whether it is the last target or one of several.
func TestStoppedTargetIsUnreliable(t *testing.T) {
	redirectConfig(t)
	// Every name under example.com answers: a wildcard zone. Under
	// example.org only the apex does.
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		if q.Name == "example.org" || strings.HasSuffix(q.Name, "example.com") {
			return dnstest.Reply{A: []string{"192.0.2.10"}}
		}
		return dnstest.NXDomain
	})
	for _, targets := range [][]string{{"example.com"}, {"example.com", "example.org"}} {
		dir := t.TempDir()
		wl, stats := filepath.Join(dir, "wl.txt"), filepath.Join(dir, "run.json")
		if err := os.WriteFile(wl, []byte("www\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		vals := formValues{
			Options: scan.Options{Config: scan.Config{
				Domain: "example.com", DNSServer: srv.Addr, Concurrency: 2, Timeout: time.Second, Attempts: 1,
				Types: []string{"A"}, Depth: 1,
			}},
			wordlist: wl, statsFile: stats,
		}
		if len(targets) > 1 {
			vals.targets = targets
		}
		loaded := loadWordlistCmd(t.Context(), vals, Options{})().(wordlistLoadedMsg)
		next, listen := Model{state: stateForm, form: newFormModel(savedConfig{})}.Update(loaded)
		drive(t, next.(Model), listen)
		data, err := os.ReadFile(stats)
		if err != nil {
			t.Fatal(err)
		}
		var s output.Summary
		if err := json.Unmarshal(data, &s); err != nil {
			t.Fatal(err)
		}
		if len(s.Targets) != len(targets) {
			t.Fatalf("%v: %d targets in the report:\n%s", targets, len(s.Targets), data)
		}
		got := s.Targets[0]
		if got.Status != "failed" || got.Verdict != scan.VerdictUnreliable || !strings.Contains(got.Reason, "Force") || got.Error == "" {
			t.Errorf("%v: stopped target: status %s, verdict %s (%s), error %q; want failed, unreliable naming Force", targets, got.Status, got.Verdict, got.Reason, got.Error)
		}
		if s.Verdict != scan.VerdictUnreliable {
			t.Errorf("%v: run verdict %s, want unreliable", targets, s.Verdict)
		}
	}
}
