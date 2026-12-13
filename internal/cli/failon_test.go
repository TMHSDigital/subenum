package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/TMHSDigital/subenum/internal/output"
)

// TestParseFailOn covers #607's -fail-on list: known conditions in any case
// and spacing, empty entries ignored, an unknown one refused by name.
func TestParseFailOn(t *testing.T) {
	got, err := parseFailOn(" Degraded, ,takeover,axfr,")
	if err != nil || len(got) != 3 || !got["degraded"] || !got["takeover"] || !got["axfr"] {
		t.Errorf("parseFailOn = %v, %v; want degraded, takeover and axfr", got, err)
	}
	if got, err := parseFailOn(""); err != nil || len(got) != 0 {
		t.Errorf("parseFailOn(\"\") = %v, %v; want no condition", got, err)
	}
	if _, err := parseFailOn("unreliable,never"); err == nil || !strings.Contains(err.Error(), `"never"`) {
		t.Errorf("parseFailOn(never): err %v, want it named", err)
	}
}

// TestFailOnHeld covers which -fail-on conditions hold for a run report:
// degraded for any verdict worse than complete, unreliable only for
// unreliable, and the findings summed over every target.
func TestFailOnHeld(t *testing.T) {
	all, _ := parseFailOn("degraded,unreliable,takeover,internal,axfr")
	clean := output.Summary{Verdict: "complete", Targets: []output.TargetSummary{{Domain: "a.example"}, {Domain: "b.example"}}}
	if held := all.held(clean); held != nil {
		t.Errorf("clean run: held %q, want none", held)
	}
	findings := output.Summary{Verdict: "complete", Targets: []output.TargetSummary{
		{Domain: "a.example", Takeover: 1, Internal: 2},
		{Domain: "b.example", Takeover: 2, AXFRAllowed: []string{"ns1.b.example"}},
	}}
	want := []string{"3 takeover candidates", "2 names with an internal address", "a zone transfer was allowed: b.example (ns1.b.example)"}
	if held := all.held(findings); !slices.Equal(held, want) {
		t.Errorf("findings: held %q, want %q", held, want)
	}
	for _, c := range []struct {
		conds, verdict string
		held           bool
	}{
		{"degraded", "degraded", true},
		{"degraded", "unreliable", true},
		{"unreliable", "degraded", false},
		{"unreliable", "unreliable", true},
		{"takeover,internal,axfr", "unreliable", false},
	} {
		set, _ := parseFailOn(c.conds)
		held := set.held(output.Summary{Verdict: c.verdict, Reason: "why"})
		if (held != nil) != c.held {
			t.Errorf("-fail-on %s, verdict %s: held %q, want held %v", c.conds, c.verdict, held, c.held)
		}
	}
	// degraded and unreliable on an unreliable run name the verdict once.
	if held := all.held(output.Summary{Verdict: "unreliable", Reason: "why"}); !slices.Equal(held, []string{"the verdict is unreliable (why)"}) {
		t.Errorf("unreliable run: held %q, want the verdict once", held)
	}
}

// TestE2EFailOn covers #607: -fail-on turns a finished run's verdict and
// findings into exit 5, so a pipeline outside GitHub can gate a scan
// without jq. Simulation and the local lab server keep it off the network.
func TestE2EFailOn(t *testing.T) {
	t.Parallel()
	wl := writeFile(t, "w.txt", "www\napi\nmail\ndev\nshop\n")
	// -max-queries leaves names untested: a degraded verdict, exit 0.
	degraded := []string{"-simulate", "-seed", "1", "-w", wl, "-max-queries", "2", "-progress=false"}
	for _, c := range []struct {
		name string
		args []string
		want int
	}{
		{"degraded run without -fail-on", nil, exitOK},
		{"degraded run, -fail-on degraded", []string{"-fail-on", "degraded"}, exitFailOn},
		{"degraded run, -fail-on unreliable", []string{"-fail-on", "unreliable"}, exitOK},
		{"degraded run, -fail-on takeover,internal", []string{"-fail-on", "takeover,internal"}, exitOK},
		{"unknown condition", []string{"-fail-on", "degraded,typo"}, exitUsage},
	} {
		code, out := runCLIMerged(t, append(append(append([]string{}, degraded...), c.args...), "example.com")...)
		if code != c.want {
			t.Errorf("%s: exit %d, want %d\n%s", c.name, code, c.want, out)
		}
		if c.want == exitFailOn && !strings.Contains(out, "-fail-on: the verdict is degraded") {
			t.Errorf("%s: no line names the condition that held\n%s", c.name, out)
		}
	}

	// Lab 10's dangling CNAMEs are takeover candidates.
	takeover := append([]string{"-simulate-zone", "lab10", "-w", writeFile(t, "t.txt", "www\nshop\n"), "-type", "A,CNAME", "-progress=false", "-rate", "200"}, labTimingArgs...)
	if code, out := runCLIMerged(t, append(takeover, "lab.example")...); code != exitOK {
		t.Errorf("lab10 without -fail-on: exit %d\n%s", code, out)
	}
	if code, out := runCLIMerged(t, append(takeover, "-fail-on", "takeover", "lab.example")...); code != exitFailOn || !strings.Contains(out, "1 takeover candidate") {
		t.Errorf("lab10 -fail-on takeover: exit %d, want %d\n%s", code, exitFailOn, out)
	}

	// Lab 7's name server allows a zone transfer, which gives a name with an
	// internal address.
	transfer := append([]string{"-axfr", "-simulate-zone", "lab7", "-w", writeFile(t, "a.txt", "www\n"), "-progress=false", "-rate", "200"}, labTimingArgs...)
	for cond, want := range map[string]int{"axfr": exitFailOn, "internal": exitFailOn, "degraded": exitOK, "takeover": exitOK} {
		if code, out := runCLIMerged(t, append(transfer, "-fail-on", cond, "lab.example")...); code != want {
			t.Errorf("lab7 -fail-on %s: exit %d, want %d\n%s", cond, code, want, out)
		}
	}
}
