// Command labbench scores subenum against the bundled lab zones, where the
// right answer is known: every name each zone file defines. It runs each
// scenario through a subenum binary, compares the names found with the zone,
// and writes a Markdown table. It fails when any run reports a name the zone
// does not have, or when a run whose lookups failed calls itself complete.
//
//	go build -o subenum . && go run ./tools/labbench -bin ./subenum -write
//
// -write replaces the table between the bench markers in README.md and
// docs/benchmark.md. -check compares the published tables with this build
// instead, and fails when a row no longer says what the build does. Lab mode
// never sends a query off the machine.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	startMarker = "<!-- bench:start -->"
	endMarker   = "<!-- bench:end -->"
	domain      = "lab.example"
	// runTimeout bounds one scenario; a lab run takes seconds.
	runTimeout = 2 * time.Minute
)

// scenario is one run: a lab and the flags it adds.
type scenario struct {
	lab   string // built-in scenario name, e.g. lab1
	zone  string // file under examples/labs, for the ground truth
	what  string // what the row shows
	flags []string
	// failing marks a run whose lookups are meant to fail, so its verdict
	// must not be complete.
	failing bool
}

var scenarios = []scenario{
	{lab: "lab1", zone: "lab1-first-scan.zone", what: "Plain scan"},
	{lab: "lab1", zone: "lab1-first-scan.zone", what: "CNAME lookups find a dangling alias", flags: []string{"-type", "A,AAAA,CNAME"}},
	{lab: "lab2", zone: "lab2-wildcard.zone", what: "Wildcard zone, filtered", flags: []string{"-force"}},
	{lab: "lab3", zone: "lab3-rate-limit.zone", what: "Resolver refusing past 40 qps, 100 workers", failing: true},
	{lab: "lab3", zone: "lab3-rate-limit.zone", what: "Same resolver, paced", flags: []string{"-rate", "30"}},
	{lab: "lab4", zone: "lab4-recursive.zone", what: "Names one to three levels down, flat"},
	{lab: "lab4", zone: "lab4-recursive.zone", what: "Same zone, recursive", flags: []string{"-recursive", "-depth", "3"}},
	{lab: "lab5", zone: "lab5-failures.zone", what: "Timeouts, SERVFAIL and REFUSED", flags: []string{"-timeout", "300"}, failing: true},
	{lab: "lab6", zone: "lab6-ipv6.zone", what: "IPv6-only and IPv4-only hosts"},
	{lab: "lab7", zone: "lab7-zone-transfer.zone", what: "Open zone transfer, wordlist only"},
	{lab: "lab7", zone: "lab7-zone-transfer.zone", what: "Same zone, transfer tried", flags: []string{"-axfr"}},
	{lab: "lab8", zone: "lab8-nsec-walk.zone", what: "NSEC-signed zone, wordlist only"},
	{lab: "lab8", zone: "lab8-nsec-walk.zone", what: "Same zone, walked", flags: []string{"-nsec-walk"}},
	{lab: "lab9", zone: "lab9-dangling-delegation.zone", what: "Dangling delegation", flags: []string{"-type", "A,NS"}},
	{lab: "lab10", zone: "lab10-dangling-cname.zone", what: "Dangling CNAMEs on hosting providers", flags: []string{"-type", "A,CNAME"}},
	{lab: "lab11", zone: "lab11-srv.zone", what: "SRV services, wordlist only", flags: []string{"-type", "A,SRV"}},
	{lab: "lab11", zone: "lab11-srv.zone", what: "Same zone, service names tried", flags: []string{"-srv", "-type", "A,SRV"}},
}

// recordTypes are the zone-file types whose owner is a name that exists.
var recordTypes = map[string]bool{"A": true, "AAAA": true, "CNAME": true, "NS": true, "MX": true, "TXT": true, "SRV": true, "HTTPS": true}

// zoneNames reads the names a lab zone defines (full names, apex and
// wildcard left out) and the names it makes fail.
func zoneNames(path string) (names, failing []string, err error) {
	f, err := os.Open(path) //nolint:gosec // a repo file named by the scenario table
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || strings.HasPrefix(fields[0], "#") || strings.HasPrefix(fields[0], "$") {
			continue
		}
		owner, typ := fields[0], strings.ToUpper(fields[1])
		if owner == "@" || strings.HasPrefix(owner, "*") || seen[owner] {
			continue
		}
		full := owner + "." + domain
		switch {
		case recordTypes[typ]:
			seen[owner] = true
			names = append(names, full)
		case typ == "TIMEOUT" || typ == "SERVFAIL" || typ == "REFUSED":
			seen[owner] = true
			failing = append(failing, full)
		}
	}
	return names, failing, sc.Err()
}

type result struct {
	Type      string `json:"type"`
	Subdomain string `json:"subdomain"`
	Verdict   string `json:"verdict"`
	Takeover  string `json:"takeover_candidate"`
}

type row struct {
	s                       scenario
	zone, found, missed, fp []string
	takeovers               int
	verdict                 string
}

func run(bin string, s scenario) (row, error) {
	names, _, err := zoneNames(filepath.Join("examples", "labs", s.zone))
	if err != nil {
		return row{}, err
	}
	args := append([]string{"-simulate-zone", s.lab, "-format", "jsonl", "-progress=false"}, s.flags...)
	args = append(args, domain)
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // the binary under test, with fixed arguments
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return row{}, err
		}
		// A scan can end non-zero and still report; only a missing summary
		// is an error below.
	}
	r := row{s: s, zone: names}
	inZone := map[string]bool{}
	for _, n := range names {
		inZone[n] = true
	}
	got := map[string]bool{}
	for _, line := range strings.Split(stdout.String(), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var res result
		if err := json.Unmarshal([]byte(line), &res); err != nil {
			return row{}, fmt.Errorf("%s: %w in %q", s.lab, err, line)
		}
		if res.Type == "summary" {
			r.verdict = res.Verdict
			continue
		}
		if got[res.Subdomain] {
			continue
		}
		got[res.Subdomain] = true
		if res.Takeover != "" {
			r.takeovers++
		}
		if inZone[res.Subdomain] {
			r.found = append(r.found, res.Subdomain)
		} else {
			r.fp = append(r.fp, res.Subdomain)
		}
	}
	if r.verdict == "" {
		return row{}, fmt.Errorf("%s %v: no run-quality summary; stderr:\n%s", s.lab, s.flags, stderr.String())
	}
	for _, n := range names {
		if !got[n] {
			r.missed = append(r.missed, strings.TrimSuffix(n, "."+domain))
		}
	}
	return r, nil
}

// table is the Markdown table of rows, stamped with the build's version and
// the date it was made on.
func table(rows []row, version, date string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Generated by `make lab-bench` with subenum %s on %s; do not edit by hand.\n\n", version, date)
	b.WriteString("| Run | Found | False positives | Takeover hints | Verdict | Missed |\n")
	b.WriteString("| :--- | ---: | ---: | ---: | :--- | :--- |\n")
	totalZone, totalFound, totalFP := 0, 0, 0
	for _, r := range rows {
		b.WriteString(r.line())
		totalZone += len(r.zone)
		totalFound += len(r.found)
		totalFP += len(r.fp)
	}
	fmt.Fprintf(&b, "\n%d runs: %d of %d zone names found, %d false positives.\n", len(rows), totalFound, totalZone, totalFP)
	return b.String()
}

// line is r's row of the table.
func (r row) line() string {
	run := r.s.lab + ": " + r.s.what
	if len(r.s.flags) > 0 {
		run += " (`" + strings.Join(r.s.flags, " ") + "`)"
	}
	missed := "-"
	if len(r.missed) > 0 {
		missed = strings.Join(r.missed, ", ")
	}
	return fmt.Sprintf("| %s | %d of %d | %d | %d | %s | %s |\n",
		run, len(r.found), len(r.zone), len(r.fp), r.takeovers, r.verdict, missed)
}

// stale lists the rows of a published table (the text of README.md or
// docs/benchmark.md) that no longer say what this build does. A run whose
// lookups are meant to fail is left out: how many names it still finds
// depends on timing, and differs from one run to the next.
func stale(published string, rows []row) []string {
	var out []string
	for _, r := range rows {
		if !r.s.failing && !strings.Contains(published, r.line()) {
			out = append(out, strings.TrimSpace(r.line()))
		}
	}
	return out
}

// uncovered checks the scenario table against the lab zones in dir: a zone
// file no scenario runs would ship without the benchmark's checks and be
// missing from the table, and a scenario whose zone file is gone cannot
// run. It returns what is wrong, sorted.
func uncovered(dir string, scenarios []scenario) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.zone"))
	if err != nil {
		return nil, err
	}
	onDisk := map[string]bool{}
	for _, f := range files {
		onDisk[filepath.Base(f)] = true
	}
	used := map[string]bool{}
	var problems []string
	for _, s := range scenarios {
		if !onDisk[s.zone] && !used[s.zone] {
			problems = append(problems, fmt.Sprintf("the scenario table names %s, which is not in %s", s.zone, dir))
		}
		used[s.zone] = true
	}
	for name := range onDisk {
		if !used[name] {
			problems = append(problems, fmt.Sprintf("%s has no row in the scenario table: add one to tools/labbench", name))
		}
	}
	slices.Sort(problems)
	return problems, nil
}

func replaceBetweenMarkers(path, body string) error {
	data, err := os.ReadFile(path) //nolint:gosec // README.md or docs/benchmark.md
	if err != nil {
		return err
	}
	text := string(data)
	start := strings.Index(text, startMarker)
	end := strings.Index(text, endMarker)
	if start < 0 || end < start {
		return fmt.Errorf("%s: no %s ... %s markers", path, startMarker, endMarker)
	}
	text = text[:start+len(startMarker)] + "\n" + body + text[end:]
	return os.WriteFile(path, []byte(text), 0o644) //nolint:gosec // a docs file
}

func main() {
	bin := flag.String("bin", "./subenum", "subenum binary to score")
	write := flag.Bool("write", false, "replace the table in README.md and docs/benchmark.md")
	check := flag.Bool("check", false, "fail when a row of the table in README.md or docs/benchmark.md differs from this build's")
	flag.Parse()

	if missing, err := uncovered(filepath.Join("examples", "labs"), scenarios); err != nil || len(missing) > 0 {
		if err != nil {
			fmt.Fprintln(os.Stderr, "labbench:", err)
		}
		for _, m := range missing {
			fmt.Fprintln(os.Stderr, "labbench:", m)
		}
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	out, err := exec.CommandContext(ctx, *bin, "-version").Output() //nolint:gosec // the binary under test
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "labbench:", err)
		os.Exit(1)
	}
	version := "dev"
	if f := strings.Fields(string(out)); len(f) > 0 {
		version = f[len(f)-1]
	}

	var rows []row
	var problems []string
	for _, s := range scenarios {
		r, err := run(*bin, s)
		if err != nil {
			fmt.Fprintln(os.Stderr, "labbench:", err)
			os.Exit(1)
		}
		if len(r.fp) > 0 {
			problems = append(problems, fmt.Sprintf("%s %v reported names the zone does not have: %v", s.lab, s.flags, r.fp))
		}
		if s.failing && r.verdict == "complete" {
			problems = append(problems, fmt.Sprintf("%s %v: lookups failed, but the verdict is complete", s.lab, s.flags))
		}
		rows = append(rows, r)
	}
	md := table(rows, version, time.Now().UTC().Format("2006-01-02"))
	fmt.Print(md)
	docs := []string{"README.md", filepath.Join("docs", "benchmark.md")}
	if *write {
		for _, path := range docs {
			if err := replaceBetweenMarkers(path, md); err != nil {
				fmt.Fprintln(os.Stderr, "labbench:", err)
				os.Exit(1)
			}
		}
	}
	if *check {
		for _, path := range docs {
			data, err := os.ReadFile(path) //nolint:gosec // README.md or docs/benchmark.md
			if err != nil {
				fmt.Fprintln(os.Stderr, "labbench:", err)
				os.Exit(1)
			}
			for _, line := range stale(string(data), rows) {
				problems = append(problems, fmt.Sprintf("%s does not have this build's row (run `make lab-bench`): %s", path, line))
			}
		}
	}
	if len(problems) > 0 {
		slices.Sort(problems)
		for _, p := range problems {
			fmt.Fprintln(os.Stderr, "labbench:", p)
		}
		os.Exit(1)
	}
}
