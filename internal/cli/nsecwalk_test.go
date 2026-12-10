package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/examples/labs"
	"github.com/TMHSDigital/subenum/internal/candidates"
)

// lab8 reads the built-in Lab 8 scenario, so a test can change a copy.
func lab8(t *testing.T) string {
	t.Helper()
	b, err := labs.Files.ReadFile("lab8-nsec-walk.zone")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestE2ELabNSECWalk covers #437: against a lab zone signed with plain
// NSEC, -nsec-walk lists every name in it, each still looked up and tagged
// with source nsec, and the report counts them; it asks for no zone
// transfer without -axfr.
func TestE2ELabNSECWalk(t *testing.T) {
	t.Parallel()
	zone := writeFile(t, "lab8.zone", "$TRANSFER allow\n"+lab8(t))
	stats := filepath.Join(t.TempDir(), "run.json")
	code, out := runCLIMerged(t, "-nsec-walk", "-simulate-zone", zone, "-w", writeFile(t, "w.txt", "www\n"), "-format", "jsonl", "-stats", stats, "-progress=false", "lab.example")
	got := seenResults(t, lastJSONLines(out))
	want := map[string][]string{
		"www.lab.example":             {"wordlist", "nsec"},
		"mail.lab.example":            {"nsec"},
		"vpn.lab.example":             {"nsec"},
		"ns1.lab.example":             {"nsec"},
		"payroll-archive.lab.example": {"nsec"},
		"qa.build-farm.lab.example":   {"nsec"},
	}
	if code != exitOK || len(got) != len(want) {
		t.Fatalf("exit %d, results %v\n%s", code, got, out)
	}
	for name, sources := range want {
		if !slices.Equal(got[name].Sources, sources) {
			t.Errorf("%s: sources %v, want %v", name, got[name].Sources, sources)
		}
	}
	if !strings.Contains(out, "NSEC walk: listed 6 names of lab.example") || strings.Contains(out, "allowed AXFR") {
		t.Errorf("want the walk reported and no transfer asked for without -axfr:\n%s", out)
	}
	if tg := axfrSummary(t, stats).Targets[0]; tg.NSECNames != 6 || tg.NSECFound != 6 || tg.NSECStop != "" || tg.ZoneDenial != "nsec" {
		t.Errorf("report nsec_names = %d, nsec_found = %d, nsec_stop = %q, zone_denial = %q; want 6, 6, none and nsec", tg.NSECNames, tg.NSECFound, tg.NSECStop, tg.ZoneDenial)
	}

	// With -axfr too, both run, and a name both give lists both.
	code, out = runCLIMerged(t, "-axfr", "-nsec-walk", "-simulate-zone", zone, "-w", writeFile(t, "w2.txt", "www\n"), "-format", "jsonl", "-progress=false", "lab.example")
	if got := seenResults(t, lastJSONLines(out)); code != exitOK || !slices.Equal(got["mail.lab.example"].Sources, []string{"axfr", "nsec"}) {
		t.Errorf("-axfr -nsec-walk: exit %d, results %v\n%s", code, got, out)
	}
}

// TestE2ELabNSECWalkNotWalkable covers #437: against an NSEC3 or unsigned
// zone -nsec-walk does nothing beyond the probe and says why.
func TestE2ELabNSECWalkNotWalkable(t *testing.T) {
	t.Parallel()
	for denial, why := range map[string]string{
		"nsec3": "the zone is signed with NSEC3, which hides its names",
		"none":  "the zone is not signed with DNSSEC",
	} {
		zone := writeFile(t, denial+".zone", strings.Replace(lab8(t), "$DNSSEC nsec", "$DNSSEC "+denial, 1))
		stats := filepath.Join(t.TempDir(), "run.json")
		code, out := runCLIMerged(t, "-nsec-walk", "-simulate-zone", zone, "-lab-score=false", "-w", writeFile(t, "w.txt", "www\n"), "-format", "jsonl", "-stats", stats, "-progress=false", "lab.example")
		if code != exitOK || !strings.Contains(out, "-nsec-walk: not walking lab.example: "+why) || strings.Contains(out, "payroll-archive") {
			t.Errorf("%s: exit %d\n%s", denial, code, out)
		}
		// #477: the lab's NSEC3 chain uses the recommended parameters, and
		// the message reports them.
		if denial == "nsec3" && !strings.Contains(out, why+" (NSEC3 parameters: 0 extra iterations, no salt)") {
			t.Errorf("nsec3: the NSEC3 parameters are not reported\n%s", out)
		}
		if tg := axfrSummary(t, stats).Targets[0]; tg.NSECNames != 0 || !strings.HasPrefix(tg.NSECStop, why) || tg.ZoneDenial != denial {
			t.Errorf("%s: report nsec_names = %d, nsec_stop = %q, zone_denial = %q", denial, tg.NSECNames, tg.NSECStop, tg.ZoneDenial)
		}
	}
	wl := writeFile(t, "wl.txt", "www\n")
	if code, out := runCLIMerged(t, "-nsec-walk", "-simulate", "-seed", "1", "-progress=false", "-w", wl, "example.com"); code != 0 || !strings.Contains(out, "-nsec-walk is ignored in simulation mode") {
		t.Errorf("simulate: exit %d\n%s", code, out)
	}
}

// TestE2ELabNSECWalkBounds covers #437: -max-queries stops the walk, which
// keeps what it listed and says why, and -exclude keeps out-of-scope names
// out of the candidates.
func TestE2ELabNSECWalkBounds(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "w.txt", "www\n")
	stats := filepath.Join(t.TempDir(), "run.json")
	code, out := runCLIMerged(t, "-nsec-walk", "-simulate-zone", "lab8", "-w", wl, "-max-queries", "3", "-stats", stats, "-progress=false", "lab.example")
	if code != exitOK || !strings.Contains(out, "stopped after 3 queries (it reached its limit of 3 queries); using the 3 names listed") {
		t.Errorf("-max-queries 3: exit %d\n%s", code, out)
	}
	if tg := axfrSummary(t, stats).Targets[0]; tg.NSECNames != 3 || !strings.Contains(tg.NSECStop, "limit of 3 queries") {
		t.Errorf("-max-queries 3: report nsec_names = %d, nsec_stop = %q", tg.NSECNames, tg.NSECStop)
	}

	code, out = runCLIMerged(t, "-nsec-walk", "-simulate-zone", "lab8", "-w", wl, "-exclude", "*.build-farm.lab.example,payroll-archive.lab.example", "-format", "jsonl", "-progress=false", "lab.example")
	got := seenResults(t, lastJSONLines(out))
	if _, ok := got["mail.lab.example"]; code != exitOK || !ok || strings.Contains(out, "payroll-archive") || strings.Contains(out, "qa.build-farm") {
		t.Errorf("-exclude: exit %d, results %v\n%s", code, got, out)
	}
}

// TestE2EResumeContinuesNSECWalk covers #482: when the interrupted run's
// NSEC walk was ended by a network failure, the resumed run goes on with it
// from where it stopped. The names it lists then are tested after every
// other candidate, so the saved position still names the same one, and the
// report counts both walks. A later resume of that run would start from the
// same lists.
func TestE2EResumeContinuesNSECWalk(t *testing.T) {
	t.Parallel()
	zone := writeFile(t, "lab8.zone", lab8(t))
	stats := filepath.Join(t.TempDir(), "run.json")
	args := []string{"-nsec-walk", "-simulate-zone", zone, "-w", writeFile(t, "w.txt", "www\n"), "-format", "jsonl", "-stats", stats, "-progress=false", "lab.example"}
	// The stopped run walked the chain up to mail (qa.build-farm sorts
	// first) and had tested its first candidate, www.
	path := writeState(t, resumeState{Args: args, Targets: []resumeTarget{{
		Domain: "lab.example", AXFRDone: true, Denial: "nsec", RootDone: 1, Processed: 1, Total: 3,
		NSEC: []string{"mail", "qa.build-farm"}, NSECStop: "read udp 127.0.0.1:53: i/o timeout", NSECResume: "mail.lab.example",
	}}})
	code, out := runCLIMerged(t, "-resume", path)
	got := seenResults(t, lastJSONLines(out))
	want := []string{"mail.lab.example", "ns1.lab.example", "payroll-archive.lab.example", "qa.build-farm.lab.example", "vpn.lab.example"}
	if code != exitOK || len(got) != len(want) {
		t.Fatalf("exit %d, results %v, want %v (www was tested before the interrupt)\n%s", code, got, want, out)
	}
	for _, name := range want {
		if !slices.Equal(got[name].Sources, []string{"nsec"}) {
			t.Errorf("%s: sources %v, want [nsec]", name, got[name].Sources)
		}
	}
	if !strings.Contains(out, "Resuming the NSEC walk of lab.example after mail.lab.example") {
		t.Errorf("want the resumed walk announced:\n%s", out)
	}
	if tg := axfrSummary(t, stats).Targets[0]; tg.NSECNames != 6 || tg.NSECStop != "" {
		t.Errorf("report nsec_names = %d, nsec_stop = %q; want all 6 names and no stop", tg.NSECNames, tg.NSECStop)
	}

	// The names a resumed walk listed are candidates after the service
	// names, the last of the interrupted run's, and stay in the state.
	plan, added := candidates.Assemble("lab.example", []string{"www"}, nil, candidates.Plan{Walked: []string{"mail"}, ServiceNames: true, WalkedLate: []string{"vpn", "mail"}})
	if _, extra := plan.Lists(); extra[0] != "mail" || extra[len(extra)-1] != "vpn" || added.WalkedLate != 1 {
		t.Errorf("extra starts %q and ends %q, %d late names added; want mail first, vpn last and 1", extra[0], extra[len(extra)-1], added.WalkedLate)
	}
	st := resumeState{Targets: []resumeTarget{{Domain: "lab.example", NSECLate: []string{"vpn", "bad name!"}, NSECResume: "mail.lab.example.net"}}}
	if dropped := st.sanitize(nil); dropped != 2 || !slices.Equal(st.Targets[0].NSECLate, []string{"vpn"}) || st.Targets[0].NSECResume != "" {
		t.Errorf("sanitized state %+v (%d dropped), want the bad name and the resume point outside the target dropped", st.Targets[0], dropped)
	}
}

// TestE2EResumeContinuesNSECWalkAfterMaxDuration covers #538: a walk that
// -max-duration stopped is continued by the resumed run from where it
// stopped, so a zone whose chain takes longer than the budget is listed in
// full over several runs. The state the resumed run started from is removed
// when it saves a new one under another name.
func TestE2EResumeContinuesNSECWalkAfterMaxDuration(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	state := filepath.Join(dir, "state.json")
	zone := writeFile(t, "lab8.zone", lab8(t))
	wl := writeFile(t, "w.txt", "www\n")
	// Four walk steps a second against a budget of 700 ms: the walk lists
	// two or three of the zone's six names.
	code, out := runCLIMerged(t, "-nsec-walk", "-simulate-zone", zone, "-w", wl, "-format", "jsonl", "-progress=false",
		"-rate", "4", "-max-duration", "700ms", "-state", state, "lab.example")
	var st resumeState
	data, err := os.ReadFile(state)
	if err != nil || json.Unmarshal(data, &st) != nil || len(st.Targets) != 1 {
		t.Fatalf("the stopped run (exit %d) saved no usable state: %v\n%s", code, err, out)
	}
	tg := st.Targets[0]
	if tg.NSECStop != "the time budget ran out" || tg.NSECResume == "" || len(tg.NSEC) == 0 || len(tg.NSEC) >= 6 {
		t.Fatalf("saved walk: %d names, stop %q, resume point %q; want part of the zone, the time budget and a resume point\n%s", len(tg.NSEC), tg.NSECStop, tg.NSECResume, out)
	}

	// Resumed from a copy under another name, as after a rename.
	moved := filepath.Join(dir, "monday.json")
	if err := os.Rename(state, moved); err != nil {
		t.Fatal(err)
	}
	code, out = runCLIMerged(t, "-resume", moved, "-rate", "0", "-max-duration", "1h")
	if code != exitOK || !strings.Contains(out, "Resuming the NSEC walk of lab.example after "+tg.NSECResume) {
		t.Fatalf("resume: exit %d, want the walk resumed after %s\n%s", code, tg.NSECResume, out)
	}
	got := seenResults(t, lastJSONLines(out))
	for _, name := range []string{"mail.lab.example", "ns1.lab.example", "payroll-archive.lab.example", "qa.build-farm.lab.example", "vpn.lab.example", "www.lab.example"} {
		if _, ok := got[name]; !ok {
			t.Errorf("%s was not found over the two runs: %v", name, got)
		}
	}
}

// TestE2EResumedRunReplacesItsState covers #538: a resumed run that stops
// again saves its state under the replayed -state name and removes the file
// it was resumed from, which would otherwise describe an earlier position.
func TestE2EResumedRunReplacesItsState(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	state, moved := filepath.Join(dir, "state.json"), filepath.Join(dir, "monday.json")
	wl := writeFile(t, "wl.txt", hostWords(200))
	stop := []string{"-t", "2", "-rate", "50", "-max-duration", "400ms"}
	code, out := runCLIMerged(t, append([]string{"-simulate", "-seed", "3", "-progress=false", "-state", state, "-w", wl, "example.com"}, stop...)...)
	if err := os.Rename(state, moved); err != nil {
		t.Fatalf("the stopped run (exit %d) saved no state: %v\n%s", code, err, out)
	}
	_, out = runCLIMerged(t, "-resume", moved, "-rate", "50", "-max-duration", "400ms")
	if _, err := os.Stat(state); err != nil {
		t.Fatalf("the run that stopped again saved no state: %v\n%s", err, out)
	}
	if _, err := os.Stat(moved); !os.IsNotExist(err) {
		t.Errorf("the state the run was resumed from is still there (err %v)\n%s", err, out)
	}
	if !strings.Contains(out, "the state this run resumed from") {
		t.Errorf("the removal is not announced:\n%s", out)
	}
}

// TestZoneAskUsesTheResolvedAttempts covers #538: the walk's attempt count
// is the run's resolved -attempts, not the larger of the raw -attempts and
// -retries values, which the command line and the config file can both set.
func TestZoneAskUsesTheResolvedAttempts(t *testing.T) {
	f := cliFlags{nsecWalk: true, attempts: 1, retries: 5, timeoutMs: 1000}
	if got := zoneAsk(f, 1, "53", nil, nil, time.Time{}).Attempts; got != 1 {
		t.Errorf("attempts %d with -attempts 1 resolved over retries 5, want 1", got)
	}
	if got := zoneAsk(f, 0, "53", nil, nil, time.Time{}).Attempts; got != 1 {
		t.Errorf("attempts %d for an unresolved count, want at least 1", got)
	}
}
