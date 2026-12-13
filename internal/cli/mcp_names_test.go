package cli

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/internal/labzone"
)

// TestMCPScanNames covers #589: scan's names, the command line's -names,
// needs no operator opt-in. The names under the domain are tested alongside
// words, the rest dropped, and the report's sources counts them. More names
// than words allows is refused.
func TestMCPScanNames(t *testing.T) {
	t.Parallel()
	z, err := labzone.Parse(strings.NewReader("@ NS ns1\nns1 A 127.0.0.1\nwww A 192.0.2.1\nlegacy-api A 192.0.2.10\n"))
	if err != nil {
		t.Fatal(err)
	}
	srv := dnstest.Start(t, z.Handler([]string{"example.test"}))
	cfg := mcpConfig{allow: []string{"example.test"}, dnsServer: srv.Addr, maxQueries: 100, rate: 1000,
		maxDuration: time.Minute, timeout: 5 * time.Second, maxCalls: 10}
	if !strings.Contains(string(scanTool(cfg).InputSchema), `"names"`) {
		t.Error("scan's schema has no names")
	}
	const call = `{"domain": "example.test", "words": ["www"], "types": ["A"], "names": ["legacy-api.example.test", "x.example.org"]}`
	report := callReport(t, func() (string, bool) {
		r := scanTool(cfg).Call(t.Context(), json.RawMessage(call))
		return r.Text, r.IsError
	})
	if names := reportNames(report); !slices.Equal(names, []string{"legacy-api.example.test", "www.example.test"}) {
		t.Errorf("results %v, want legacy-api and www", names)
	}
	if !slices.Equal(report.Sources, []mcpSource{{Name: "names", Names: 1}}) {
		t.Errorf("sources %+v, want names with 1 name", report.Sources)
	}

	tooMany := make([]string, maxMCPWords+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("n%d.example.test", i)
	}
	b, err := json.Marshal(map[string]any{"domain": "example.test", "names": tooMany})
	if err != nil {
		t.Fatal(err)
	}
	if r := scanTool(cfg).Call(t.Context(), b); !r.IsError || !strings.Contains(r.Text, "names has") {
		t.Errorf("too many names: %+v", r)
	}
}

// TestE2EMCPLabScanNames covers #589 on lab_scan: a name no lab wordlist has
// is found when the agent passes it in names.
func TestE2EMCPLabScanNames(t *testing.T) {
	t.Parallel()
	_, replies := runMCPSession(t, []string{"-max-queries", "1000"},
		mcpCall{"lab_scan", `{"scenario": "lab7-zone-transfer", "words": ["www"], "types": ["A"], "names": ["billing-legacy.lab.example"]}`})
	r := mcpReportOf(t, replies[0])
	if names := reportNames(r); !slices.Contains(names, "billing-legacy") {
		t.Errorf("lab7 results %v lack billing-legacy from names", names)
	}
	if !slices.Equal(r.Sources, []mcpSource{{Name: "names", Names: 1}}) {
		t.Errorf("sources %+v, want names with 1 name", r.Sources)
	}
}
