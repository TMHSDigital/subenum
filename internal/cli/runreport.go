package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/passive"
	"github.com/TMHSDigital/subenum/internal/scan"
)

const reportUsage = "Usage: subenum report -stats <run.json> [-results <results.jsonl>] [-changes <changes.jsonl>] [-limit 50]"

// defaultReportLimit is how many entries each list of a report shows before
// it says how many more there are.
const defaultReportLimit = 50

// runReport is `subenum report` (#421): it writes a run's Markdown summary
// from its -stats file, and the takeover candidates and -diff changes from
// its results and changes files, the summary the GitHub Action puts on the
// job page. It sends no DNS query.
func runReport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	statsPath := fs.String("stats", "", "The run's -stats file (JSON); required")
	resultsPath := fs.String("results", "", "The run's results (JSONL, as -o writes it), for the takeover candidates")
	changesPath := fs.String("changes", "", "The run's -diff output (JSONL, as standard output carries it), for the names added, removed and changed")
	limit := fs.Int("limit", defaultReportLimit, "Most entries each list shows; the rest are counted")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(stderr, reportUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if *statsPath == "" || fs.NArg() > 0 || *limit < 1 {
		_, _ = fmt.Fprintln(stderr, reportUsage)
		return exitUsage
	}
	fail := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "Error: "+format+"\n", a...)
		return exitFailure
	}
	data, err := os.ReadFile(*statsPath)
	if err != nil {
		return fail("reading -stats file: %v", err)
	}
	var summary output.Summary
	if err := json.Unmarshal(data, &summary); err != nil || summary.Type != "summary" {
		if err == nil {
			err = errors.New("not a subenum -stats report")
		}
		return fail("reading -stats file %s: %v", *statsPath, err)
	}
	// Only the entries a list shows are kept, so the report's memory does
	// not grow with the run's results (#580).
	var results, changes *reportList
	if *resultsPath != "" {
		results = newReportList(*limit)
		if err = readReportEntries(*resultsPath, func(e reportEntry) { results.add(e.Takeover != "", "takeover", e) }); err != nil {
			return fail("reading -results file: %v", err)
		}
	}
	if *changesPath != "" {
		changes = newReportList(*limit)
		if err = readReportEntries(*changesPath, func(e reportEntry) { changes.add(e.Change != "", e.Change, e) }); err != nil {
			return fail("reading -changes file: %v", err)
		}
	}
	if _, err := io.WriteString(stdout, markdownReport(summary, results, changes, *changesPath != "", *limit)); err != nil {
		return fail("writing the report: %v", err)
	}
	return exitOK
}

// reportEntry is the part of a result line a report reads.
type reportEntry struct {
	Type            string       `json:"type"` // "summary" on a JSONL file's last line
	Subdomain       string       `json:"subdomain"`
	Records         []dns.Record `json:"records"`
	Takeover        string       `json:"takeover_candidate"`
	Change          string       `json:"change"`
	PreviousRecords []dns.Record `json:"previous_records"`
}

// reportList is what a report lists from a results or changes file: the
// first limit entries of each kind and how many there are of each, so a
// file of a million results is not held to list fifty (#580).
type reportList struct {
	limit   int
	entries map[string][]reportEntry
	counts  map[string]int
}

func newReportList(limit int) *reportList {
	return &reportList{limit: limit, entries: map[string][]reportEntry{}, counts: map[string]int{}}
}

// add counts e under kind when keep is set, and keeps it while the kind has
// fewer than limit entries.
func (l *reportList) add(keep bool, kind string, e reportEntry) {
	if !keep {
		return
	}
	l.counts[kind]++
	if len(l.entries[kind]) < l.limit {
		l.entries[kind] = append(l.entries[kind], e)
	}
}

// kind returns the entries kept of kind and how many the file had; a nil
// list has none.
func (l *reportList) kind(kind string) ([]reportEntry, int) {
	if l == nil {
		return nil, 0
	}
	return l.entries[kind], l.counts[kind]
}

// readReportEntries reads a JSONL (or JSON array) results file and passes
// each entry but the summary line to add, one at a time: a JSON array is
// decoded element by element, not as a whole (#580).
func readReportEntries(path string, add func(reportEntry)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	br := bufio.NewReader(f)
	dec := json.NewDecoder(br)
	wrap := func(err error) error { return fmt.Errorf("%s: %w", path, err) }
	decode := func() error {
		var e reportEntry
		if err := dec.Decode(&e); err != nil {
			return wrap(err)
		}
		if e.Type != "summary" {
			add(e)
		}
		return nil
	}
	for {
		c, err := nextJSONByte(dec, br)
		if errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return wrap(err)
		}
		if c != '[' {
			if err := decode(); err != nil {
				return err
			}
			continue
		}
		if _, err := dec.Token(); err != nil {
			return wrap(err)
		}
		for dec.More() {
			if err := decode(); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return wrap(err)
		}
	}
}

// nextJSONByte returns the first byte of dec's next value without reading
// it: from what dec has buffered, or else from br, dec's source, whose
// leading white space it drops (dec would skip it too).
func nextJSONByte(dec *json.Decoder, br *bufio.Reader) (byte, error) {
	if buffered, ok := dec.Buffered().(io.ByteReader); ok {
		for {
			c, err := buffered.ReadByte()
			if err != nil {
				break
			}
			if !isJSONSpace(c) {
				return c, nil
			}
		}
	}
	for {
		c, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		if !isJSONSpace(c) {
			return c, br.UnreadByte()
		}
	}
}

func isJSONSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// markdownReport renders the summary: the verdict and its reason, a table
// of the targets, the takeover candidates, and with -diff the changes. Each
// list shows at most limit entries and counts the rest. withChanges says a
// changes file was given; without one a -diff run's counts are still shown.
func markdownReport(s output.Summary, results, changes *reportList, withChanges bool, limit int) string {
	var b strings.Builder
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(&b, format+"\n", a...) }
	// The verdict and the reason come from the stats file, and the reason
	// can quote what a server said: they are text, never markup.
	p("### subenum: %s", mdText(s.Verdict))
	p("")
	p("%s", mdText(s.Reason))
	p("")
	p("| Target | Verdict | Found | Queries | Takeover candidates | Internal addresses |")
	p("|---|---|---|---|---|---|")
	var takeovers int64
	for _, t := range s.Targets {
		// -permute and -ptr hits are counted apart from the main pass (#458).
		found := t.Found + int64(t.PTRFound)
		if t.Permutation != nil {
			found += int64(t.Permutation.Found)
		}
		takeovers += t.Takeover
		p("| %s | %s | %d | %d | %d | %d |", mdCell(t.Domain), mdCell(t.Verdict), found, t.QueriesSent, t.Takeover, t.Internal)
	}
	// What failed is named here: under the action's -silent the step log
	// has no line about it (#564).
	var problems []string
	for _, t := range s.Targets {
		for _, problem := range targetProblems(t, len(s.Targets) > 1) {
			problems = append(problems, fmt.Sprintf("- `%s`: %s", mdSpan(t.Domain), mdText(problem)))
		}
	}
	// list prints lines, the first of total, and counts the rest.
	list := func(lines []string, total int) {
		for i, line := range lines {
			if i == limit {
				break
			}
			p("%s", line)
		}
		if total > limit {
			p("- ...and %d more", total-limit)
		}
	}
	if len(problems) > 0 {
		p("")
		p("**Problems:**")
		list(problems, len(problems))
	}
	// The zone's own exposure, from -axfr and -nsec-walk (#590): it is in
	// the stats file, so it is shown with or without -results.
	if exposure := zoneExposure(s.Targets); len(exposure) > 0 {
		p("")
		p("**Zone exposure:**")
		list(exposure, len(exposure))
	}
	if takeovers > 0 {
		p("")
		p("**Takeover candidates:** %d", takeovers)
		entries, total := results.kind("takeover")
		var lines []string
		for _, r := range entries {
			lines = append(lines, fmt.Sprintf("- `%s`: %s", mdSpan(r.Subdomain), mdCell(r.Takeover)))
		}
		list(lines, total)
	}
	if d := s.Diff; d != nil {
		p("")
		p("**Changes since the previous results:** %d added, %d removed, %d changed.", d.Added, d.Removed, d.Changed)
		// Removed is only what was checked (#564).
		switch {
		case s.Verdict != scan.VerdictComplete:
			p("")
			p("Removed names were not checked: the run was %s, so a previous name it did not find may only have failed its lookup.", mdText(s.Verdict))
		case d.StillResolving > 0 || d.Unverified > 0:
			p("")
			p("Not reported as removed: %d previous names that still resolve but were not among this run's candidates, %d that could not be checked.", d.StillResolving, d.Unverified)
		}
		if withChanges {
			for _, change := range []struct{ name, prefix string }{{"added", "+"}, {"removed", "-"}, {"changed", "~"}} {
				entries, total := changes.kind(change.name)
				var lines []string
				for _, c := range entries {
					line := fmt.Sprintf("- `%s %s`", change.prefix, mdSpan(c.Subdomain))
					if change.name == "changed" {
						line += fmt.Sprintf(": %s -> %s", recordSpan(c.PreviousRecords), recordSpan(c.Records))
					}
					lines = append(lines, line)
				}
				list(lines, total)
			}
		}
	}
	return b.String()
}

// targetProblems lists what went wrong with t, in plain text: its error, the
// reason for a verdict below complete when the report has several targets
// (with one, the report's reason is the target's), each passive source that
// failed or stopped at a limit, and a zone transfer that could not be
// attempted (#564).
func targetProblems(t output.TargetSummary, several bool) []string {
	var problems []string
	if t.Error != "" {
		problems = append(problems, t.Error)
	}
	if several && t.Verdict != scan.VerdictComplete && t.Reason != "" && t.Reason != t.Error {
		problems = append(problems, t.Verdict+": "+t.Reason)
	}
	for _, src := range t.Sources {
		label := passive.Labels[src.Name]
		if label == "" {
			label = src.Name
		}
		switch {
		case src.Error != "":
			problems = append(problems, label+" lookup failed: "+src.Error)
		case src.Truncated:
			problems = append(problems, label+" results truncated; some names may be missing")
		}
	}
	if t.AXFRError != "" {
		problems = append(problems, "zone transfer could not be attempted: "+t.AXFRError)
	}
	return problems
}

// zoneExposure lists, as Markdown lines, each target whose name servers
// allowed a zone transfer or whose zone can be walked with NSEC (#590).
func zoneExposure(targets []output.TargetSummary) []string {
	var lines []string
	for _, t := range targets {
		if len(t.AXFRAllowed) > 0 {
			servers := make([]string, len(t.AXFRAllowed))
			for i, ns := range t.AXFRAllowed {
				servers[i] = "`" + mdSpan(ns) + "`"
			}
			lines = append(lines, fmt.Sprintf("- `%s`: zone transfer allowed by %s", mdSpan(t.Domain), strings.Join(servers, ", ")))
		}
		if t.ZoneDenial == "nsec" {
			lines = append(lines, fmt.Sprintf("- `%s`: NSEC zone, every name can be listed by walking it", mdSpan(t.Domain)))
		}
	}
	return lines
}

// recordSpan renders records as one code span, "none" when there are none.
// Record values come from the scanned zone, so backticks and control
// characters are replaced.
func recordSpan(records []dns.Record) string {
	if len(records) == 0 {
		return "none"
	}
	parts := make([]string, len(records))
	for i, r := range records {
		parts[i] = r.Type + " " + r.Value
	}
	return "`" + mdSpan(strings.Join(parts, ", ")) + "`"
}

// mdSpan makes s safe inside a Markdown code span: a backtick would end the
// span and a control character break the line, so both become "?".
func mdSpan(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '`' || r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

// mdCell makes s safe in a table cell or list text: as mdSpan, and a pipe
// would split the cell.
func mdCell(s string) string {
	return mdText(s)
}

// mdText makes s plain text in Markdown: control characters (newlines
// included) become a space, the characters that start markup, links,
// images, emphasis or HTML are backslash-escaped, and a table's | is too.
func mdText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x20 || r == 0x7f:
			b.WriteByte(' ')
		case strings.ContainsRune("\\`*_[]<>!|&#", r):
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
