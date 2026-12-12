package report

import (
	"testing"

	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// TestInputs covers #563: a failed source or zone transfer lowers a
// target's verdict, to unreliable when there was nothing to test, and
// never raises a worse one.
func TestInputs(t *testing.T) {
	failedCT := []output.SourceSummary{{Name: "ct", Error: "503"}, {Name: "wayback", Names: 3}}
	cases := []struct {
		name   string
		in     output.TargetSummary
		want   string
		reason string
	}{
		{"no failure", output.TargetSummary{Total: 5, Verdict: scan.VerdictComplete, Reason: "ok", Sources: []output.SourceSummary{{Name: "ct"}}},
			scan.VerdictComplete, "ok"},
		{"failed source next to words", output.TargetSummary{Total: 5, Verdict: scan.VerdictComplete, Sources: failedCT},
			scan.VerdictDegraded, "Certificate Transparency lookup failed; the names it would have given were not tested"},
		{"failed source and transfer", output.TargetSummary{Total: 5, Verdict: scan.VerdictComplete, Sources: failedCT, AXFRError: "no NS"},
			scan.VerdictDegraded, "Certificate Transparency lookup, zone transfer failed; the names they would have given were not tested"},
		{"nothing to test", output.TargetSummary{Verdict: scan.VerdictComplete, AXFRError: "no NS"},
			scan.VerdictUnreliable, "no candidates to test: zone transfer failed"},
		{"already unreliable", output.TargetSummary{Total: 5, Verdict: scan.VerdictUnreliable, Reason: "timeouts", Sources: failedCT},
			scan.VerdictUnreliable, "timeouts"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.in
			Inputs(&got)
			if got.Verdict != tc.want || got.Reason != tc.reason {
				t.Errorf("verdict %s (%s), want %s (%s)", got.Verdict, got.Reason, tc.want, tc.reason)
			}
		})
	}
}
