package cli

import (
	"encoding/csv"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/internal/output"
)

// TestE2ECertificateTransparency covers #130: a name only CT knows is
// found, the report counts the CT names, and a CT outage is a warning, not
// a failed scan. Everything runs against local servers.
func TestE2ECertificateTransparency(t *testing.T) {
	t.Parallel()
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		if (q.Name == "www.example.com" || q.Name == "legacy-billing.example.com") && q.Type == dnsmessage.TypeA {
			return dnstest.Reply{A: []string{"192.0.2.10"}}
		}
		if q.Name == "www.example.com" || q.Name == "legacy-billing.example.com" {
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	})
	ctUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"name_value": "legacy-billing.example.com\n*.www.example.com\nunrelated.org"}]`))
	}))
	defer ctUp.Close()
	ctDown := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer ctDown.Close()

	wl := writeFile(t, "wl.txt", "www\nmail\n")
	stats := filepath.Join(t.TempDir(), "run.json")
	scan := func(base string) (int, string, output.Summary) {
		code, out := runCLIWith(t, runArgs{sourceURLs: map[string]string{"ct": base + "/"},
			args: append(localArgs("-ct", "-dns-server", srv.Addr, "-type", "A", "-progress=false", "-stats", stats, "-w", wl), "example.com")})
		var s output.Summary
		if data, err := os.ReadFile(stats); err == nil {
			_ = json.Unmarshal(data, &s)
		}
		return code, out, s
	}

	code, out, s := scan(ctUp.URL)
	if code != 0 || !strings.Contains(out, "legacy-billing.example.com") {
		t.Fatalf("exit %d, results %q: the CT-only name was not found", code, out)
	}
	if got := s.Targets[0].CTNames; got != 2 { // legacy-billing and www
		t.Errorf("ct_names = %d, want 2", got)
	}

	code, out, s = scan(ctDown.URL)
	if code != 0 || !strings.Contains(out, "www.example.com") || strings.Contains(out, "legacy-billing") {
		t.Errorf("CT down: exit %d, results %q; want the wordlist scan only", code, out)
	}
	if s.Targets[0].CTError == "" {
		t.Error("CT down: the report has no ct_error")
	}
	// #563: the names CT would have given were never tested.
	if s.Verdict != "degraded" || !strings.Contains(s.Reason, "Certificate Transparency lookup failed") {
		t.Errorf("CT down: verdict %s (%s), want degraded naming the CT lookup", s.Verdict, s.Reason)
	}
}

// TestE2ENoWordlistSourceFailed covers #563: with -no-wordlist, a target
// whose only source failed had nothing to test. It is unreliable, not
// "complete, all 0 lookups got a definitive answer", and the action does
// not save such a run as its baseline.
func TestE2ENoWordlistSourceFailed(t *testing.T) {
	t.Parallel()
	srv := dnstest.Start(t, func(dnstest.Query) dnstest.Reply { return dnstest.NXDomain })
	ctDown := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer ctDown.Close()
	stats := filepath.Join(t.TempDir(), "run.json")
	runCLIWith(t, runArgs{sourceURLs: map[string]string{"ct": ctDown.URL + "/"},
		args: append(localArgs("-silent", "-ct", "-no-wordlist", "-dns-server", srv.Addr, "-type", "A", "-progress=false", "-stats", stats), "example.com")})
	data, err := os.ReadFile(stats)
	if err != nil {
		t.Fatal(err)
	}
	var s output.Summary
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	if s.Verdict != "unreliable" || !strings.Contains(s.Reason, "no candidates to test: Certificate Transparency lookup failed") {
		t.Errorf("verdict %s (%s), want unreliable: no candidates, CT failed", s.Verdict, s.Reason)
	}
	if uploads, ok := actionSavesBaseline(t, s.Verdict); ok && uploads {
		t.Error("the action saves an unreliable run as its baseline")
	}
	if uploads, ok := actionSavesBaseline(t, "complete"); ok && !uploads {
		t.Error("the action does not save a complete run as its baseline")
	}
}

// actionSavesBaseline runs the action's step that picks what the baseline
// artifact carries, for a run with verdict, and reports whether it uploads
// the results. ok is false when there is no bash to run it with.
func actionSavesBaseline(t *testing.T, verdict string) (uploads, ok bool) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		return false, false
	}
	data, err := os.ReadFile("action.yml") // the tests run from the module root (TestMain)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	start := strings.Index(text, `carry="$RUNNER_TEMP/subenum-carry"`)
	end := strings.Index(text, "# 0 = ok, 4 = changes found")
	if start < 0 || end < start {
		t.Fatal("action.yml has no baseline carry block")
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "results.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ghOutput := filepath.Join(dir, "github_output")
	cmd := exec.CommandContext(t.Context(), bash, "-s")
	cmd.Stdin = strings.NewReader(text[start:end])
	slash := filepath.ToSlash
	cmd.Env = append(os.Environ(), "RUNNER_TEMP="+slash(dir), "GITHUB_OUTPUT="+slash(ghOutput), "BASELINE=subenum-baseline",
		"PREVIOUS=", "verdict="+verdict, "out="+slash(out), "base="+slash(filepath.Join(dir, "base")), "resumed=false", "key=k")
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("carry block: %v\n%s", err, msg)
	}
	got, _ := os.ReadFile(ghOutput)
	return strings.Contains(string(got), "upload=true"), true
}

// TestE2EPassiveSources covers #193: -sources asks each source once, merges
// their names as candidates, and the report has an entry per source, a
// failed one included. -ct is short for -sources ct.
func TestE2EPassiveSources(t *testing.T) {
	t.Parallel()
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch q.Name {
		case "www.example.com", "legacy-billing.example.com", "old-shop.example.com":
			if q.Type == dnsmessage.TypeA {
				return dnstest.Reply{A: []string{"192.0.2.10"}}
			}
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	})
	ctUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"name_value": "legacy-billing.example.com"}]`))
	}))
	defer ctUp.Close()
	wayback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("http://old-shop.example.com/cart\nhttps://www.example.com/\n"))
	}))
	defer wayback.Close()
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer down.Close()

	wl := writeFile(t, "wl.txt", "www\nmail\n")
	stats := filepath.Join(t.TempDir(), "run.json")
	report := func() output.TargetSummary {
		var s output.Summary
		data, err := os.ReadFile(stats)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &s); err != nil {
			t.Fatal(err)
		}
		return s.Targets[0]
	}

	code, out := runCLIWith(t, runArgs{sourceURLs: map[string]string{"ct": ctUp.URL + "/", "wayback": wayback.URL},
		args: append(localArgs("-ct", "-sources", "wayback", "-dns-server", srv.Addr, "-type", "A", "-progress=false", "-stats", stats, "-w", wl), "example.com")})
	if code != 0 || !strings.Contains(out, "legacy-billing.example.com") || !strings.Contains(out, "old-shop.example.com") {
		t.Fatalf("exit %d, results %q: want the CT and the Wayback name", code, out)
	}
	tg := report()
	if len(tg.Sources) != 2 || tg.Sources[0] != (output.SourceSummary{Name: "ct", Names: 1, Found: 1}) || tg.Sources[1] != (output.SourceSummary{Name: "wayback", Names: 2, Found: 2}) {
		t.Errorf("report sources = %+v, want ct 1 (1 found) and wayback 2 (2 found)", tg.Sources)
	}
	if tg.CTNames != 1 {
		t.Errorf("ct_names = %d, want 1 (the ct entry, for compatibility)", tg.CTNames)
	}

	// #273: each result names every source that proposed it, in JSONL and in
	// a CSV column.
	want := map[string]string{
		"www.example.com":            "wordlist;wayback",
		"legacy-billing.example.com": "ct",
		"old-shop.example.com":       "wayback",
	}
	sourceArgs := runArgs{sourceURLs: map[string]string{"ct": ctUp.URL + "/", "wayback": wayback.URL}}
	scanArgs := append(localArgs("-sources", "ct,wayback", "-dns-server", srv.Addr, "-type", "A", "-progress=false", "-w", wl), "example.com")
	sourceArgs.args = append([]string{"-format", "jsonl"}, scanArgs...)
	code, out = runCLIWith(t, sourceArgs)
	got := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var r struct {
			Type      string   `json:"type"`
			Subdomain string   `json:"subdomain"`
			Sources   []string `json:"sources"`
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("bad line %q: %v", line, err)
		}
		if r.Type != "summary" {
			got[r.Subdomain] = strings.Join(r.Sources, ";")
		}
	}
	if code != 0 || !maps.Equal(got, want) {
		t.Errorf("jsonl: exit %d, sources = %v, want %v", code, got, want)
	}
	sourceArgs.args = append([]string{"-format", "csv"}, scanArgs...)
	code, out = runCLIWith(t, sourceArgs)
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil || len(rows) == 0 || !slices.Equal(rows[0], []string{"subdomain", "type", "value", "sources", "first_seen", "last_seen"}) {
		t.Fatalf("csv: exit %d, err %v, rows %q; want a sources column", code, err, rows)
	}
	got = map[string]string{}
	for _, row := range rows[1:] {
		got[row[0]] = row[3]
	}
	if !maps.Equal(got, want) {
		t.Errorf("csv: sources = %v, want %v", got, want)
	}

	code, out = runCLIWith(t, runArgs{sourceURLs: map[string]string{"ct": ctUp.URL + "/", "wayback": down.URL},
		args: append(localArgs("-sources", "wayback,ct", "-dns-server", srv.Addr, "-type", "A", "-progress=false", "-stats", stats, "-w", wl), "example.com")})
	if code != 0 || !strings.Contains(out, "legacy-billing.example.com") || strings.Contains(out, "old-shop") {
		t.Errorf("wayback down: exit %d, results %q; want the CT name only", code, out)
	}
	if tg := report(); len(tg.Sources) != 2 || tg.Sources[1].Name != "wayback" || tg.Sources[1].Error == "" {
		t.Errorf("wayback down: report sources = %+v, want a wayback error", tg.Sources)
	}

	if code, out := runCLIMerged(t, "-sources", "ct,shodan", "-w", wl, "example.com"); code != exitUsage || !strings.Contains(out, "shodan") {
		t.Errorf("unknown source: exit %d\n%s", code, out)
	}
}

// TestE2ECertSpotter covers #416: -sources certspotter reads Cert Spotter's
// pages, its names are candidates whose results name it, and the report has
// its entry. -ct does not fall back to it.
func TestE2ECertSpotter(t *testing.T) {
	t.Parallel()
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch q.Name {
		case "www.example.com", "vpn.example.com":
			if q.Type == dnsmessage.TypeA {
				return dnstest.Reply{A: []string{"192.0.2.10"}}
			}
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	})
	spotter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("after") != "" {
			_, _ = w.Write([]byte(`[]`))
			return
		}
		_, _ = w.Write([]byte(`[{"id":"9","dns_names":["*.vpn.example.com","gone.example.com"]}]`))
	}))
	defer spotter.Close()
	ctDown := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ctDown.Close()

	wl := writeFile(t, "wl.txt", "www\n")
	stats := filepath.Join(t.TempDir(), "run.json")
	urls := map[string]string{"ct": ctDown.URL + "/", "certspotter": spotter.URL}
	code, out := runCLIWith(t, runArgs{sourceURLs: urls,
		args: append(localArgs("-sources", "certspotter", "-format", "jsonl", "-dns-server", srv.Addr, "-type", "A", "-progress=false", "-stats", stats, "-w", wl), "example.com")})
	if code != 0 || !strings.Contains(out, `"subdomain":"vpn.example.com"`) || !strings.Contains(out, `"sources":["certspotter"]`) {
		t.Fatalf("exit %d, results %q: want vpn.example.com proposed by certspotter", code, out)
	}
	var s output.Summary
	data, err := os.ReadFile(stats)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	if src := s.Targets[0].Sources; len(src) != 1 || src[0] != (output.SourceSummary{Name: "certspotter", Names: 2, Found: 1}) {
		t.Errorf("report sources = %+v, want certspotter 2 (1 found)", src)
	}

	// crt.sh failing does not bring Cert Spotter in.
	code, out = runCLIWith(t, runArgs{sourceURLs: urls,
		args: append(localArgs("-ct", "-dns-server", srv.Addr, "-type", "A", "-progress=false", "-w", wl), "example.com")})
	if code != 0 || strings.Contains(out, "vpn.example.com") {
		t.Errorf("-ct with crt.sh down: exit %d, results %q; want no Cert Spotter names", code, out)
	}
}

// TestE2EOTX covers #489: -sources otx reads OTX's passive DNS, its names
// are candidates whose results name it, and a refusal is the source's error
// with the key hint while the scan goes on.
func TestE2EOTX(t *testing.T) {
	t.Parallel()
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		switch q.Name {
		case "www.example.com", "intranet.example.com":
			if q.Type == dnsmessage.TypeA {
				return dnstest.Reply{A: []string{"192.0.2.10"}}
			}
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	})
	otx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"passive_dns":[{"hostname":"intranet.example.com"},{"hostname":"gone.example.com"}],"count":2}`))
	}))
	defer otx.Close()
	refused := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer refused.Close()

	wl := writeFile(t, "wl.txt", "www\n")
	stats := filepath.Join(t.TempDir(), "run.json")
	code, out := runCLIWith(t, runArgs{sourceURLs: map[string]string{"otx": otx.URL + "/"},
		args: append(localArgs("-sources", "otx", "-format", "jsonl", "-dns-server", srv.Addr, "-type", "A", "-progress=false", "-stats", stats, "-w", wl), "example.com")})
	if code != 0 || !strings.Contains(out, `"subdomain":"intranet.example.com"`) || !strings.Contains(out, `"sources":["otx"]`) {
		t.Fatalf("exit %d, results %q: want intranet.example.com proposed by otx", code, out)
	}
	var s output.Summary
	data, err := os.ReadFile(stats)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	if src := s.Targets[0].Sources; len(src) != 1 || src[0] != (output.SourceSummary{Name: "otx", Names: 2, Found: 1}) {
		t.Errorf("report sources = %+v, want otx 2 (1 found)", src)
	}

	code, out = runCLIMergedWith(t, runArgs{sourceURLs: map[string]string{"otx": refused.URL + "/"},
		args: append(localArgs("-sources", "otx", "-dns-server", srv.Addr, "-type", "A", "-progress=false", "-w", wl), "example.com")})
	if code != 0 || !strings.Contains(out, "www.example.com") || !strings.Contains(out, "OTX_API_KEY") {
		t.Errorf("OTX refusing: exit %d\n%s\nwant the scan to go on and the key hint", code, out)
	}
}

// TestE2ELabRefusesSources: passive sources reach external services, so lab
// mode refuses them, and simulation ignores them with a note.
func TestE2ELabRefusesSources(t *testing.T) {
	t.Parallel()
	zone := filepath.Join("examples", "labs", "lab1-first-scan.zone")
	if code, out := runCLIMerged(t, "-sources", "wayback", "-simulate-zone", zone, "lab.example"); code != exitUsage || !strings.Contains(out, "-sources") {
		t.Errorf("lab: exit %d\n%s", code, out)
	}
	wl := writeFile(t, "wl.txt", "www\n")
	if code, out := runCLIMerged(t, "-sources", "wayback", "-simulate", "-seed", "1", "-progress=false", "-w", wl, "example.com"); code != 0 || !strings.Contains(out, "-sources is ignored in simulation mode") {
		t.Errorf("simulate: exit %d\n%s", code, out)
	}
}

// TestE2ESimulateSkipsCT covers #150: simulation mode sends nothing off the
// machine, so -ct is ignored with a note instead of querying crt.sh.
func TestE2ESimulateSkipsCT(t *testing.T) {
	t.Parallel()
	hit := false
	ct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit = true
		_, _ = w.Write([]byte(`[]`))
	}))
	defer ct.Close()

	wl := writeFile(t, "wl.txt", "www\nmail\n")
	code, out := runCLIMergedWith(t, runArgs{sourceURLs: map[string]string{"ct": ct.URL + "/"},
		args: []string{"-ct", "-simulate", "-seed", "1", "-progress=false", "-w", wl, "example.com"}})
	if code != 0 || !strings.Contains(out, "-ct is ignored in simulation mode") {
		t.Errorf("exit %d, want 0 and a note that -ct is ignored\n%s", code, out)
	}
	if hit {
		t.Error("-simulate -ct contacted the CT server")
	}
}

// TestE2ELabRefusesCT: -ct reaches crt.sh, so lab mode refuses it.
func TestE2ELabRefusesCT(t *testing.T) {
	t.Parallel()
	zone := filepath.Join("examples", "labs", "lab1-first-scan.zone")
	if code, out := runCLIMerged(t, "-ct", "-simulate-zone", zone, "lab.example"); code != exitUsage || !strings.Contains(out, "-ct") {
		t.Errorf("exit %d\n%s", code, out)
	}
}
