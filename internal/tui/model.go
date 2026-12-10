// Package tui provides a Bubble Tea terminal UI for subenum.
package tui

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/TMHSDigital/subenum/data"
	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/passive"
	"github.com/TMHSDigital/subenum/internal/ptrpass"
	"github.com/TMHSDigital/subenum/internal/report"
	"github.com/TMHSDigital/subenum/internal/scan"
	"github.com/TMHSDigital/subenum/internal/wordlist"
)

type appState int

const (
	stateForm appState = iota
	stateScan
)

// Model is the root Bubble Tea model.
type Model struct {
	state    appState
	form     formModel
	scanView scanViewModel
	cancel   context.CancelFunc
	// loadCancel stops the load a ctrl+r started (the wordlist, the passive
	// sources, the zone transfer and the NSEC walk) while it runs; esc calls
	// it and the form comes back (#518). Nil when no load is running.
	loadCancel context.CancelFunc
	events     <-chan scan.Event
	width      int
	height     int

	// Optional structured output file. The viewport stays human-readable; these
	// mirror resolved records to disk in the chosen format when an output file
	// is configured on the form.
	out     *output.Writer
	outFile *output.File

	opts    Options
	vals    formValues // the running scan's settings, for its report
	seed    uint64
	started time.Time
	final   scan.Event // the event that ended the scan, for a saved file's summary (#332)

	// What the Sources and Permute fields add around the scan (#274).
	lookups  []sourceLookup  // the passive sources asked, in order
	cands    *candidates.Set // who proposed each name a source had; nil without sources
	foundBy  map[string]int  // results per source that proposed them
	entries  []string        // the main pass's wordlist entries, not permuted again
	extra    []string        // the names the sources and the zone added, not permuted again either
	names    []string        // the main pass's results: permutation seeds
	pool     *dns.Pool       // the resolver pool, for the permutation pass too
	deadline time.Time       // Max Duration's end, shared by both passes
	zone     *zoneAnswer     // the Zone Transfer and NSEC Walk answer; nil when neither ran (#418)

	// What the PTR pass starts from (#476): the records and names of every
	// result of the passes before it. Kept only when the pass will run.
	ptrRecords [][]dns.Record
	ptrFound   []string

	// labStop shuts down the running lab's local server once its scan is
	// left; nil outside a lab (#528).
	labStop func()
}

// Options configure the TUI.
type Options struct {
	// Version is reported in the run-quality summary.
	Version string
	// Settings are flag values from the command line, SUBENUM_* variables or
	// the config file, keyed by flag name. They pre-fill the form over its
	// remembered values, as they override built-in defaults on the command
	// line (#118, #195).
	Settings map[string]string
	// Domain is the domain argument given with -tui; it pre-fills the
	// Domain field when set (#195).
	Domain string
	// SourceURLs replace the passive sources' endpoints, by source name;
	// tests point them at local servers.
	SourceURLs map[string]string
	// TransferPort is the port zone transfers and the DNSSEC probe go to;
	// "" is 53. Tests point it at a local server.
	TransferPort string
	// Warnings are shown on the form until the first scan starts, such as
	// the flags given with -tui that the form has no field for (#418).
	Warnings []string
	// Labs are the built-in lab scenarios the Lab Scenario field offers, in
	// order (#528).
	Labs []string
	// StartLab serves a lab scenario for lab.example from a loopback DNS
	// server, returning its address and a function that shuts it down.
	StartLab func(name string) (addr string, stop func(), err error)
	// LabWords is the lab wordlist, which a lab scans when the Wordlist
	// field is empty, as -simulate-zone does without -w.
	LabWords string
}

// New creates the root model starting on the form screen.
func New(opts Options) Model {
	saved, _ := loadSavedConfig()
	form := newFormModel(opts.prefill(saved))
	form.warnings = opts.Warnings
	form.labs = opts.Labs
	return Model{
		state: stateForm,
		form:  form,
		opts:  opts,
	}
}

// prefill overlays the launch options on the remembered form values.
func (o Options) prefill(saved savedConfig) savedConfig {
	sc := withSettings(saved, o.Settings)
	if o.Domain != "" {
		sc.Domain = o.Domain
	}
	return sc
}

// Start runs the TUI and returns an exit code: 1 if the TUI itself failed,
// the last scan failed (#55) or its results file could not be written
// (#155), else 0.
func Start(opts Options) int {
	p := tea.NewProgram(New(opts)) // View asks for the alternate screen
	final, err := p.Run()
	if m, ok := final.(Model); ok {
		m.stopLab()
	}
	if err != nil {
		return 1
	}
	return exitCode(final)
}

// stopLab shuts down the lab server the last scan ran against, if any.
func (m *Model) stopLab() {
	if m.labStop != nil {
		m.labStop()
		m.labStop = nil
	}
}

// exitCode maps the final model to the process exit code.
func exitCode(final tea.Model) int {
	if m, ok := final.(Model); ok && (m.scanView.failed() || m.scanView.outputErr) {
		return 1
	}
	return 0
}

// Init satisfies tea.Model.
func (m Model) Init() tea.Cmd {
	// Kick off cursor blink for the initially focused form field.
	return m.form.initCmd()
}

// Update satisfies tea.Model.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch m.state {
	case stateForm:
		return m.updateForm(msg)
	case stateScan:
		return m.updateScan(msg)
	}
	return m, nil
}

func (m Model) updateForm(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		switch msg.String() {
		case "ctrl+c":
			if m.loadCancel != nil {
				m.loadCancel()
			}
			return m, tea.Quit

		case "esc":
			// Stops the lookups before the scan: an NSEC walk or a slow
			// source can take minutes, and until now only quitting ended
			// them (#518). What the load sends back is then ignored.
			if m.form.loading && m.loadCancel != nil {
				m.loadCancel()
				m.loadCancel = nil
				m.form.loading = false
				return m, nil
			}

		case "ctrl+r":
			if m.form.loading {
				return m, nil
			}
			vals, errStr := m.form.validate()
			if errStr != "" {
				m.form.err = errStr
				return m, nil
			}
			m.form.err = ""
			m.form.loading = true
			m.form.asking = len(vals.sources) > 0 && !vals.Simulate
			m.form.zoning = askingZone(vals)
			// Load the wordlist off the event loop so a large list cannot
			// freeze the UI (#55); beginScan runs when it arrives.
			ctx, cancel := context.WithCancel(context.Background())
			m.loadCancel = cancel
			return m, loadWordlistCmd(ctx, vals, m.opts)
		}

	case wordlistLoadedMsg:
		if msg.ctx != nil && msg.ctx.Err() != nil {
			if msg.labStop != nil {
				msg.labStop()
			}
			return m, nil // a load esc cancelled; another may be running
		}
		started := false // beginScan takes over the lab server
		defer func() {
			if !started && msg.labStop != nil {
				msg.labStop()
			}
		}()
		if m.loadCancel != nil {
			m.loadCancel() // done: release the context
			m.loadCancel = nil
		}
		m.form.loading = false
		if msg.labErr != nil {
			m.form.err = "cannot start the lab: " + msg.labErr.Error()
			return m, nil
		}
		if msg.err != nil {
			m.form.err = "cannot read wordlist: " + msg.err.Error()
			return m, nil
		}
		switch {
		case msg.cfg.noWordlist && len(msg.entries)+len(msg.extra) == 0:
			m.form.err = "no names to test: the sources, name servers and service names gave none"
			return m, nil
		case len(msg.entries) == 0 && !msg.cfg.noWordlist:
			m.form.err = "wordlist has no valid entries"
			return m, nil
		}
		if msg.poolErr != nil {
			m.form.err = msg.poolErr.Error()
			return m, nil
		}
		next, cmd := m.beginScan(msg)
		started = next.(Model).labStop != nil
		return next, cmd

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
	}

	var cmd tea.Cmd
	m.form, cmd = m.form.Update(msg)
	return m, cmd
}

// loadWordlistCmd reads and normalizes the wordlist, builds the resolver
// pool and asks the passive sources, in a tea.Cmd goroutine. Cancelling ctx
// stops the sources' requests and the zone's queries.
func loadWordlistCmd(ctx context.Context, vals formValues, o Options) tea.Cmd {
	return func() tea.Msg {
		var labStop func()
		if vals.lab != "" {
			// The scan, its zone queries and its passes all go to the lab's
			// local server, as -simulate-zone's do (#406, #528).
			if o.StartLab == nil {
				return wordlistLoadedMsg{ctx: ctx, cfg: vals, labErr: errors.New("this build has no lab scenarios")}
			}
			addr, stop, err := o.StartLab(vals.lab)
			if err != nil {
				return wordlistLoadedMsg{ctx: ctx, cfg: vals, labErr: err}
			}
			vals.DNSServer, vals.ZoneServer, labStop = addr, addr, stop
		}
		entries, skipped, err := loadWordlist(vals, o)
		pool, poolErr := loadPool(vals)
		msg := wordlistLoadedMsg{ctx: ctx, cfg: vals, entries: entries, skipped: skipped, err: err, pool: pool, poolErr: poolErr, labStop: labStop}
		// The sources and the name servers are asked only for a scan that
		// will start, and never in simulation mode, which sends nothing off
		// the machine (#274, #418).
		sources := !vals.Simulate && len(vals.sources) > 0
		zone := askingZone(vals)
		// The service names are looked up like wordlist entries, in
		// simulation mode too, unless Exclude rules the domain out, which
		// the scan's preflight refuses (#419, #476).
		srv := vals.srv && !scan.TargetOutOfScope(vals.Exclude, vals.Domain)
		if err != nil || poolErr != nil || len(entries) == 0 && !vals.noWordlist || !sources && !zone && !srv {
			return msg
		}
		if vals.nsecWalk && vals.MaxDuration > 0 {
			// Max Duration covers the walk, as -max-duration does (#437).
			msg.deadline = time.Now().Add(vals.MaxDuration)
		}
		// The zone is asked while the sources are, as on the command line
		// (#365); its names are added after theirs.
		var wg sync.WaitGroup
		if zone {
			wg.Go(func() {
				z := askZone(ctx, vals, o, msg.deadline)
				msg.zone = &z
			})
		}
		if sources {
			msg.lookups = fetchSources(ctx, vals.Domain, vals.sources, o)
		}
		wg.Wait()
		// The same candidate set as the command line's, joined by the same
		// code in the same order (#347, #472). Transferred and walked names
		// are candidates like a source's: each is still looked up (#85,
		// #437); the service names come after every other name (#419).
		plan := candidates.Plan{ServiceNames: srv}
		for _, l := range msg.lookups {
			plan.Sources = append(plan.Sources, candidates.Proposal{Source: l.Source, Names: l.Names})
		}
		if z := msg.zone; z != nil {
			if vals.axfr {
				plan.Transfer = z.Names
			}
			if vals.nsecWalk {
				plan.Walked = z.Walked
			}
		}
		var added candidates.Added
		msg.cands, added = candidates.Assemble(vals.Domain, entries, nil, plan)
		for i := range msg.lookups {
			msg.lookups[i].added = added.Sources[i]
		}
		if z := msg.zone; z != nil {
			z.addedAXFR, z.addedNSEC = added.Transfer, added.Walked
		}
		if srv {
			msg.srvNames, msg.srvAdded = len(candidates.ServiceNames()), added.ServiceNames
		}
		msg.entries, msg.extra = msg.cands.Lists()
		return msg
	}
}

// askingZone reports whether the scan asks the domain's name servers first:
// Zone Transfer or NSEC Walk is on, outside simulation mode, for a domain
// Exclude does not rule out, which the scan's preflight refuses (#372, #418).
func askingZone(vals formValues) bool {
	return vals.zoneLookup() && !vals.Simulate && !scan.TargetOutOfScope(vals.Exclude, vals.Domain)
}

// loadWordlist reads the file named on the form, or the bundled list when the
// field is empty, the way the CLI treats a missing -w (#288). A file is
// streamed, as the CLI streams -w, rather than held whole in memory (#411).
func loadWordlist(vals formValues, o Options) (entries []string, skipped int, err error) {
	pr := wordlist.NewPreparer()
	switch {
	case vals.noWordlist:
		return nil, 0, nil // only the names the other fields add (#527)
	case vals.wordlist != "":
		err = wordlist.EachLineOf(vals.wordlist, pr.Add)
	case vals.lab != "":
		// A lab brings its own list, as -simulate-zone does without -w (#528).
		err = wordlist.EachLine(strings.NewReader(o.LabWords), pr.Add)
	default:
		err = wordlist.EachLine(strings.NewReader(data.Subdomains5k), pr.Add)
	}
	if err != nil {
		return nil, 0, err
	}
	entries, _, skipped = pr.Prepared().For(vals.Domain)
	return entries, skipped, nil
}

// loadPool builds the resolver pool from the Resolver Pool file, as the CLI
// does for -r (#195). It returns nil without a file, and in simulation mode,
// which sends no DNS queries.
func loadPool(vals formValues) (*dns.Pool, error) {
	if vals.resolvers == "" || vals.Simulate {
		return nil, nil
	}
	lines, err := wordlist.ReadLines(vals.resolvers)
	if err != nil {
		return nil, fmt.Errorf("cannot read resolver pool: %w", err)
	}
	pool, err := dns.NewPoolFromLines(lines, vals.Timeout, vals.RatePerResolver)
	if errors.Is(err, dns.ErrNoResolvers) {
		err = fmt.Errorf("%s %w", vals.resolvers, err)
	}
	if err != nil {
		return nil, fmt.Errorf("resolver pool: %w", err)
	}
	return pool, nil
}

func (m Model) beginScan(loaded wordlistLoadedMsg) (tea.Model, tea.Cmd) {
	vals, entries, skipped, pool := loaded.cfg, loaded.entries, loaded.skipped, loaded.pool
	// Create the context up front so cancel is always assigned to the model
	// before any early return. This satisfies static analysis tools that
	// require the cancellation function to be demonstrably reachable.
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel

	seed := rand.Uint64()
	started := time.Now()

	// Open the optional output file before switching screens so a create error
	// is reported on the form rather than mid-scan.
	if vals.outputFile != "" {
		f, ferr := output.CreateFile(vals.outputFile)
		if ferr != nil {
			cancel()
			m.form.err = "cannot create output file: " + ferr.Error()
			return m, nil
		}
		m.outFile = f
		m.out = newFileWriter(f, vals, vals.format, seed, started)
	}
	m.vals, m.seed, m.started, m.final = vals, seed, started, scan.Event{}
	m.lookups, m.cands, m.foundBy = loaded.lookups, loaded.cands, map[string]int{}
	m.entries, m.extra, m.names, m.pool, m.deadline, m.zone = entries, loaded.extra, nil, pool, time.Time{}, loaded.zone

	m.state = stateScan
	m.labStop = loaded.labStop
	m.scanView = newScanViewModel(m.width, m.height, vals.Simulate)
	m.scanView.lab = vals.lab
	if vals.lab != "" {
		m.scanView.addMessage(labBanner(vals.lab))
	}
	m.scanView.permute = vals.permute
	// As on the command line, the PTR pass sends nothing in simulation mode
	// and does not run for a domain Exclude rules out (#436).
	m.scanView.ptr = vals.ptr && !vals.Simulate && !scan.TargetOutOfScope(vals.Exclude, vals.Domain)
	m.ptrRecords, m.ptrFound = nil, nil
	if vals.ptr && vals.Simulate {
		m.scanView.addMessage(dimStyle.Render("Note: PTR Lookups sends no reverse lookups in simulation mode"))
	}
	// Same facts the CLI prints: the seed that reproduces a simulation, and
	// how many wordlist entries were dropped (#80).
	if vals.Simulate {
		m.scanView.seed = seed
	}
	if skipped > 0 {
		m.scanView.addMessage(wildcardStyle.Render("⚠ " + wordlist.SkippedLine(skipped)))
	}

	if vals.resolvers != "" && vals.Simulate {
		m.scanView.addMessage(dimStyle.Render(report.SimulationNote("the resolver pool is", false)))
	}

	if len(vals.sources) > 0 && vals.Simulate {
		m.scanView.addMessage(dimStyle.Render(report.SimulationNote("the passive sources are", true)))
	}
	// Same lines as the CLI's: what each source gave, or why the scan runs
	// without its names (#274).
	for _, l := range m.lookups {
		label := passive.Labels[l.Source]
		switch {
		case !l.Fetched:
			m.scanView.addMessage(wildcardStyle.Render(fmt.Sprintf("⚠ %s; scanning without %s names", l.Err, label)))
			continue
		case l.Truncated != "":
			m.scanView.addMessage(wildcardStyle.Render("⚠ " + l.Truncated))
		}
		m.scanView.addMessage(dimStyle.Render(passive.AddedLine(label, len(l.Names), vals.Domain, l.added)))
	}
	if vals.zoneLookup() && vals.Simulate {
		m.scanView.addMessage(dimStyle.Render(report.SimulationNote("Zone Transfer and NSEC Walk are", false)))
	}
	// Same lines as the CLI's -axfr and -nsec-walk (#418).
	if z := m.zone; z != nil {
		for _, note := range z.notes {
			style := dimStyle
			if strings.HasPrefix(note, "Warning: ") || strings.HasPrefix(note, "Zone ") {
				style = wildcardStyle // a failure, or a zone anyone can list
			}
			m.scanView.addMessage(style.Render(note))
		}
		if vals.axfr && len(z.Allowed) > 0 {
			m.scanView.addMessage(dimStyle.Render(passive.AddedLine("Zone transfer", len(z.Names), vals.Domain, z.addedAXFR)))
		}
		if vals.nsecWalk && len(z.Walked) > 0 {
			m.scanView.addMessage(dimStyle.Render(passive.AddedLine("NSEC walk", len(z.Walked), vals.Domain, z.addedNSEC)))
		}
	}

	if loaded.srvNames > 0 {
		m.scanView.addMessage(dimStyle.Render(passive.AddedLine("Service Names", loaded.srvNames, vals.Domain, loaded.srvAdded)))
	}

	// Same notice as the CLI's, so the TUI user knows which list ran (#288).
	switch {
	case vals.noWordlist:
	case vals.wordlist == "" && vals.lab != "":
		m.scanView.addMessage(dimStyle.Render("Note: empty wordlist field: using the built-in lab wordlist"))
	case vals.wordlist == "":
		m.scanView.addMessage(dimStyle.Render("Note: empty wordlist field: using the " + wordlist.BundledName))
	}

	opts := vals.options(entries, seed)
	opts.Extra = loaded.extra
	opts.Pool = pool
	if vals.MaxDuration > 0 {
		// The budget starts with the scan, as -max-duration's starts when the
		// CLI's scans do (#274), or with the NSEC walk before it (#418).
		m.deadline = loaded.deadline
		if m.deadline.IsZero() {
			m.deadline = time.Now().Add(vals.MaxDuration)
		}
		opts.Deadline = m.deadline
	}
	cfg := opts.Config

	// Persist form values for next session (best-effort).
	_ = saveConfig(vals.saved)

	events := make(chan scan.Event, 128)
	m.events = events
	go scan.Run(ctx, cfg, events)

	return m, listenForEvents(events)
}

// newFileWriter returns a writer for a results file in the same shape as the
// CLI's: a takeover column when CNAME records are requested (#118), and with
// sources or a permutation pass, what proposed each result (#274).
func newFileWriter(f *output.File, vals formValues, format output.Format, seed uint64, started time.Time) *output.Writer {
	w := output.NewFile(f.Writer, vals.Simulate, format)
	// The CLI's options, seen dates and sources column included (#520).
	w.Configure(output.ScanResultOptions(output.ScanFile{
		Types: vals.Types, Seed: seed, Live: !vals.Simulate && vals.lab == "", At: started,
	}))
	return w
}

func (m Model) updateScan(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		// The save prompt (#332) takes every key but ctrl+c while it is open.
		if m.scanView.saving && msg.String() != "ctrl+c" {
			if m.scanView.handleSaveKey(msg) {
				m.saveResults(expandHome(strings.TrimSpace(m.scanView.savePath)))
			}
			return m, nil
		}
		// The result filter (#221) takes its keys first; while it is being
		// typed it takes every key but ctrl+c, so q and r can be typed.
		if m.scanView.handleFilterKey(msg) {
			return m, nil
		}
		switch msg.String() {
		case "s":
			if m.scanView.done {
				m.scanView.saving = true
				m.scanView.overwritePath = ""
				if m.scanView.savePath == "" {
					m.scanView.savePath = m.defaultSavePath()
				}
			}
		case "ctrl+c":
			// Once the scan has finished there is nothing to abort; quit
			// instead of relabelling a completed scan as "Aborted" (#43).
			if m.scanView.done {
				return m, tea.Quit
			}
			if m.cancel != nil {
				m.cancel()
			}
			// Mark the scan as aborted so the upcoming EventDone (scan.Run still
			// drains and emits EventDone) renders the "Aborted" status line.
			m.scanView.aborted = true
		case "q":
			if m.scanView.done {
				return m, tea.Quit
			}
		case "r":
			if m.scanView.done {
				if m.cancel != nil {
					m.cancel()
				}
				// Defensive: the output file is normally closed on EventDone, but
				// make sure it is not left open before starting a new scan.
				_ = m.finalizeOutput(false)
				m.stopLab()
				// Restore the values just scanned so the user doesn't re-type
				// everything. They already include the launch options, which
				// are not applied again: that would undo edits made on the
				// form (#195). They come from the model, not from the saved
				// file: saving is best effort, and a file that could not be
				// written, or that another instance wrote since, holds some
				// other scan's values (#518).
				m.state = stateForm
				m.form = newFormModel(m.vals.saved)
				m.form.labs = m.opts.Labs
				// No size message follows, and the form scrolls by it (#287).
				m.form.width, m.form.height = m.width, m.height
				m.events = nil
				return m, m.form.initCmd()
			}
		}

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height

	case permutationReadyMsg:
		return m.beginPermutation(msg)

	case ptrReadyMsg:
		return m.beginPTR(msg)
	}

	var svCmd tea.Cmd
	m.scanView, svCmd = m.scanView.Update(msg)

	// After each scan event, re-register the listener so the next event is
	// consumed. Stop listening once the scan is done.
	ev, ok := msg.(eventMsg)
	if !ok {
		return m, svCmd
	}
	switch {
	case ev.Kind == scan.EventDone && !m.scanView.done:
		// A pass finished and the PTR pass follows (#476): its lookups run
		// off the event loop, and beginPTR runs when they are back.
		if m.scanView.stage == stagePTR {
			return m, tea.Batch(svCmd, m.startPTR())
		}
		// The main pass finished and a permutation pass follows (#274): its
		// candidates are built off the event loop, and beginPermutation runs
		// when they arrive.
		return m, tea.Batch(svCmd, permutationCmd(m.vals.Domain, m.entries, m.extra, m.names, m.cands))
	case ev.Kind == scan.EventDone && ev.Stopped && m.scanView.main == nil:
		// The scan stopped before testing candidates (an early error such as a
		// wildcard zone without Force, #99): close the file without finalizing,
		// mirroring the CLI, which skips Finish so no empty JSON array is written.
		m.final = ev.Event
		m.reportOutputErr(m.finalizeOutput(false))
		// The CLI writes its -stats file for a run that stopped early too.
		m.writeStats(m.summary(ev.Event))
		return m, svCmd
	case ev.Kind == scan.EventDone:
		// Successful completion (including user abort, which still drains and
		// emits EventDone): finalize structured output to close the streamed JSON
		// array and flush CSV and partial results. A JSONL file ends with the
		// run-quality summary, as the CLI's does (#118). A permutation pass
		// that stopped early still leaves the main pass's results to write.
		m.finishOutput(ev.Event)
		return m, svCmd
	case ev.Kind == scan.EventResult:
		m.record(ev.Result, ev.Followed)
	}
	// A kind this view does not know yet must not stall the scan: the
	// listener is re-armed for it like any other event (#165).
	return m, tea.Batch(svCmd, listenForEvents(m.events))
}

// record keeps a result for the permutation pass's seeds and writes it to
// the output file, saying what proposed it when the scan has sources or a
// permutation pass (#274).
func (m *Model) record(r scan.Result, followed bool) {
	res := output.Result{Result: r}
	switch stage := m.scanView.stage; {
	case followed:
		res.Sources = candidates.FromRecords // a found name's record named it (#432, #494)
		res.Permutation = stage == stagePermute
		if stage != stagePTR && stage != stagePermute && m.vals.permute {
			m.names = append(m.names, r.Subdomain)
		}
	case stage == stagePTR:
		res.Sources = candidates.FromPTR
	case stage == stagePermute:
		res.Permutation, res.Sources = true, candidates.FromPermute
	default:
		// Every result says what proposed it, as on the command line
		// (#520): "wordlist" when nothing else could have.
		res.Sources = []string{candidates.Wordlist}
		if m.cands != nil {
			res.Sources = m.cands.SourcesOf(r.Subdomain)
		}
		if m.vals.permute {
			m.names = append(m.names, r.Subdomain)
		}
	}
	if m.scanView.ptr && m.scanView.stage != stagePTR {
		m.ptrRecords = append(m.ptrRecords, r.Records)
		m.ptrFound = append(m.ptrFound, r.Subdomain)
	}
	for _, src := range res.Sources {
		m.foundBy[src]++
	}
	// The scan view has just added this result as its last line; keep what
	// proposed it there too, so a saved file says so (#332).
	if n := len(m.scanView.results); n > 0 {
		m.scanView.results[n-1].res = res
	}
	if m.out != nil {
		m.out.Emit(res)
	}
}

// beginPermutation starts the permutation pass over the candidates built
// from the main pass's results: a second scan with the same settings, one
// level deep. With nothing to scan, or after ctrl+c, the scan ends here.
func (m Model) beginPermutation(msg permutationReadyMsg) (tea.Model, tea.Cmd) {
	sv := &m.scanView
	if sv.main == nil || sv.done {
		return m, nil
	}
	if msg.seeds > 0 {
		sv.perm = &permutationPass{seeds: msg.seeds, candidates: len(msg.candidates)}
	}
	if len(msg.candidates) == 0 || sv.aborted {
		return m.afterPermutation()
	}
	if msg.capped {
		sv.addMessage(dimStyle.Render(fmt.Sprintf("Permutation pass: %d seed names give more than %d candidates; the pass stops building them there, taking the seeds in sorted order", msg.seeds, candidates.MaxPermutations)))
	}
	if msg.tooLong > 0 {
		sv.addMessage(dimStyle.Render(fmt.Sprintf("Permutation pass: skipped %d candidates longer than 253 characters", msg.tooLong)))
	}
	// Max Names is one budget for the scan's passes, as -max-queries is on
	// the command line (#478): this pass tests what the main pass left, and
	// with nothing left its candidates count as skipped by the cap.
	left := m.vals.MaxQueries - int(sv.main.Processed)
	if m.vals.MaxQueries > 0 && left <= 0 {
		n := int64(len(msg.candidates))
		sv.addMessage(dimStyle.Render(fmt.Sprintf("Permutation pass: %s of %d was spent by the scan; %d candidates not tested", settingLabel(scan.SettingMaxQueries), m.vals.MaxQueries, n)))
		sv.perm.done, sv.perm.final = true, scan.Event{Kind: scan.EventDone, Total: n, Stats: scan.Stats{Skipped: n}}
		sv.sumPasses()
		return m.afterPermutation()
	}
	sv.addMessage(dimStyle.Render(fmt.Sprintf("Permutation pass: %d candidates from %d seed names", len(msg.candidates), msg.seeds)))
	sv.processed, sv.total, sv.eta, sv.etaText = 0, int64(len(msg.candidates)), nil, ""

	// Under Recursive, children of a found permutation would be built from
	// the candidate list itself, so the pass is flat, as the CLI's is (#111).
	opts := m.vals.options(msg.candidates, m.seed)
	opts.Recursive, opts.Depth = false, 1
	opts.Pool, opts.Deadline = m.pool, m.deadline
	if m.vals.MaxQueries > 0 {
		opts.MaxQueries = left
	}
	// The main pass already checked the domain for a wildcard (#464).
	opts.WildcardCheck = sv.main.WildcardCheck

	ctx, cancel := context.WithCancel(context.Background())
	if m.cancel != nil {
		m.cancel() // the main pass's context; it has ended
	}
	m.cancel = cancel
	events := make(chan scan.Event, 128)
	m.events = events
	go scan.Run(ctx, opts.Config, events)
	return m, listenForEvents(events)
}

// afterPermutation ends a scan whose permutation pass had nothing to test,
// or goes on to the PTR pass when one follows (#476).
func (m Model) afterPermutation() (tea.Model, tea.Cmd) {
	sv := &m.scanView
	if sv.ptr && !sv.aborted {
		sv.stage = stagePTR
		return m, m.startPTR()
	}
	sv.done = true
	m.finishOutput(*sv.main)
	return m, nil
}

// startPTR begins the PTR pass (#476): the PTR records of the public
// addresses the passes so far found are looked up off the event loop, with
// the command line's code and bounds, and beginPTR runs when they are back.
// ctrl+c cancels the lookups.
func (m *Model) startPTR() tea.Cmd {
	ctx, cancel := context.WithCancel(context.Background())
	if m.cancel != nil {
		m.cancel() // the pass before it; it has ended
	}
	m.cancel = cancel
	sv := &m.scanView
	// The wildcard fingerprints' addresses belong to no name found (#436).
	fingerprints := [][]dns.Record{sv.main.Stats.Fingerprint}
	if p := sv.perm; p != nil && p.done {
		fingerprints = append(fingerprints, p.final.Stats.Fingerprint)
	}
	vals, records, found := m.vals, m.ptrRecords, m.ptrFound
	entries, extra, pool, deadline := m.entries, m.extra, m.pool, m.deadline
	return func() tea.Msg {
		addrs := ptrpass.Addresses(records, fingerprints...)
		msg := ptrReadyMsg{addresses: len(addrs)}
		if len(addrs) == 0 {
			return msg
		}
		msg.lookups = ptrpass.Lookup(ctx, addrs, ptrpass.Options{
			Resolver:    vals.DNSServer,
			Timeout:     vals.Timeout,
			Rate:        vals.Rate,
			Concurrency: vals.Concurrency,
			MaxQueries:  vals.MaxQueries,
			Deadline:    deadline,
			Exclude:     vals.Exclude,
			Pool:        pool,
			Attempts:    vals.Attempts,
		})
		msg.candidates = ptrpass.Candidates(vals.Domain, msg.lookups.Names, entries, extra, found, vals.Exclude)
		return msg
	}
}

// beginPTR starts the scan of the names the PTR records gave: a flat pass
// with the same settings, so a stale PTR record is not reported, within
// what the passes before it left of Max Names (#478). With nothing to
// scan, or after ctrl+c, the scan ends here.
func (m Model) beginPTR(msg ptrReadyMsg) (tea.Model, tea.Cmd) {
	sv := &m.scanView
	if sv.main == nil || sv.done || sv.stage != stagePTR {
		return m, nil
	}
	end := func() (tea.Model, tea.Cmd) {
		sv.done = true
		m.finishOutput(*sv.main)
		return m, nil
	}
	note := func(format string, a ...any) {
		sv.addMessage(dimStyle.Render("PTR pass: " + fmt.Sprintf(format, a...)))
	}
	if msg.addresses == 0 {
		if !sv.aborted {
			note("no public addresses to look up")
		}
		return end()
	}
	lk := msg.lookups
	sv.ptrp = &ptrPass{addresses: lk.Asked, queries: lk.Queries, candidates: len(msg.candidates), expired: lk.Expired, failed: lk.Failed}
	if lk.Failed > 0 {
		note("%s", ptrpass.FailedNote(int64(lk.Failed), int64(lk.Asked)))
	}
	if lk.Excluded > 0 {
		note("skipped %d addresses whose reverse names %s rules out", lk.Excluded, settingLabel(scan.SettingExclude))
	}
	if lk.Capped > 0 {
		note("%s of %d left %d addresses unasked", settingLabel(scan.SettingMaxQueries), m.vals.MaxQueries, lk.Capped)
	}
	if lk.Expired {
		note("%s ran out after %d of %d addresses", settingLabel(scan.SettingMaxDuration), lk.Asked, msg.addresses)
	}
	if sv.aborted {
		return end()
	}
	note("%d addresses gave %d names, %d of them new under %s", lk.Asked, len(lk.Names), len(msg.candidates), m.vals.Domain)
	if len(msg.candidates) == 0 {
		return end()
	}
	spent, wildcard := sv.main.Processed, sv.main.WildcardCheck
	if p := sv.perm; p != nil && p.done {
		spent += p.final.Processed
		if p.final.WildcardCheck != nil {
			wildcard = p.final.WildcardCheck
		}
	}
	left := m.vals.MaxQueries - int(spent)
	if m.vals.MaxQueries > 0 && left <= 0 {
		n := int64(len(msg.candidates))
		note("%s of %d was spent by the scan; %d names the PTR records gave were not tested", settingLabel(scan.SettingMaxQueries), m.vals.MaxQueries, n)
		sv.ptrp.done, sv.ptrp.final = true, scan.Event{Kind: scan.EventDone, Total: n, Stats: scan.Stats{Skipped: n}}
		sv.sumPasses()
		return end()
	}
	sv.processed, sv.total, sv.eta, sv.etaText = 0, int64(len(msg.candidates)), nil, ""

	opts := m.vals.options(msg.candidates, m.seed)
	opts.Recursive, opts.Depth = false, 1
	opts.Pool, opts.Deadline = m.pool, m.deadline
	if m.vals.MaxQueries > 0 {
		opts.MaxQueries = left
	}
	// The passes before it already checked the domain for a wildcard (#464).
	opts.WildcardCheck = wildcard

	ctx, cancel := context.WithCancel(context.Background())
	if m.cancel != nil {
		m.cancel() // the lookups' context; they have ended
	}
	m.cancel = cancel
	events := make(chan scan.Event, 128)
	m.events = events
	go scan.Run(ctx, opts.Config, events)
	return m, listenForEvents(events)
}

// finishOutput writes the run-quality summary and closes the output file
// once the scan, with its permutation pass if it has one, has ended. final
// is the event that ended it.
func (m *Model) finishOutput(final scan.Event) {
	if main := m.scanView.main; main != nil {
		final = *main // the report's counts are the main pass's (#298)
	}
	m.final = final
	summary := m.summary(final)
	if m.out != nil {
		m.out.Summary(summary)
	}
	m.reportOutputErr(m.finalizeOutput(true))
	m.writeStats(summary)
}

// writeStats writes the run-quality report to the Stats File, if one is
// set, as -stats does (#418). A failure is reported on the scan screen and
// fails the run, as the CLI's does.
func (m *Model) writeStats(summary output.Summary) {
	if m.vals.statsFile == "" {
		return
	}
	if err := output.WriteSummaryFile(m.vals.statsFile, summary); err != nil {
		m.scanView.outputErr = true
		m.scanView.addMessage(errorStyle.Render("✗ cannot write the stats file: " + err.Error()))
		return
	}
	m.scanView.addMessage(dimStyle.Render("Wrote the run-quality report to " + m.vals.statsFile))
}

// defaultSavePath is the save prompt's starting path: the form's Output
// file if it had one, else subenum-<domain> with the form's format's
// extension (#332).
func (m *Model) defaultSavePath() string {
	if m.vals.outputFile != "" {
		return m.vals.outputFile
	}
	return "subenum-" + m.vals.Domain + m.vals.format.Ext()
}

// saveFormat picks a saved file's format from its extension, falling back
// to the form's Format for any other name (#332).
func saveFormat(path string, fallback output.Format) output.Format {
	if f, ok := output.FormatForExt(path); ok {
		return f
	}
	return fallback
}

// saveResults writes the results the filter shows to path, in the format its
// extension names, the way the Output file would have (#332). A text file
// carries each result's records while the records view is on, as with
// -show-records. The outcome is a notice on the scan screen; a failed save
// leaves an existing file unchanged and does not change the exit code.
func (m *Model) saveResults(path string) {
	sv := &m.scanView
	if _, err := os.Lstat(path); err == nil && sv.overwritePath != path {
		// The viewport may be filtered or have discarded earlier results.
		// Never replace an existing file on the first Enter (#360).
		sv.saving, sv.overwritePath = true, path
		return
	}
	sv.overwritePath = ""
	results := sv.toSave()
	format := saveFormat(path, m.vals.format)
	err := func() error {
		f, err := output.CreateFile(path)
		if err != nil {
			return err
		}
		w := newFileWriter(f, m.vals, format, m.seed, m.started)
		w.SetShowRecords(sv.records)
		for _, r := range results {
			w.Emit(r)
		}
		w.Summary(m.summary(m.final))
		err = w.Finish()
		if cerr := f.Close(err == nil); err == nil {
			err = cerr
		}
		return err
	}()
	if err != nil {
		sv.addMessage(errorStyle.Render("✗ cannot save results: " + err.Error()))
		return
	}
	text := fmt.Sprintf("Saved %d results to %s", len(results), path)
	if sv.filtered() {
		text += fmt.Sprintf(" (the %d of %d the filter shows)", len(results), len(sv.results))
	}
	if sv.dropped > 0 {
		text += fmt.Sprintf("; %d earlier results were no longer kept", sv.dropped)
	}
	sv.addMessage(dimStyle.Render(text))
}

// finalizeOutput closes the optional output file. When finish is true the
// structured writer is finalized first (streamed JSON array closed, CSV
// flushed) and the file replaces any existing one; when false it is discarded
// and an existing results file is left untouched (#52).
// Safe to call when no output file is configured.
// It returns the first write, flush, or close error so the scan view can tell
// the user the results file is incomplete.
func (m *Model) finalizeOutput(finish bool) error {
	if m.out == nil {
		return nil
	}
	var firstErr error
	keep := func(err error) {
		if firstErr == nil && err != nil {
			firstErr = err
		}
	}
	if finish {
		keep(m.out.Finish())
	}
	if m.outFile != nil {
		keep(m.outFile.Close(finish))
	}
	m.out = nil
	m.outFile = nil
	return firstErr
}

// summary builds the run-quality report for the finished scan.
func (m *Model) summary(final scan.Event) output.Summary {
	status := report.StatusOK
	switch {
	case m.scanView.failed():
		status = report.StatusFailed
	case m.scanView.aborted:
		status = report.StatusInterrupted
	}
	t := report.Target(m.vals.Domain, status, "", true, final, settingLabel)
	lookups := make([]passive.Lookup, len(m.lookups))
	for i, l := range m.lookups {
		lookups[i] = l.Lookup
	}
	report.Sources(&t, lookups, m.foundBy)
	if z := m.zone; z != nil {
		report.Zone(&t, z.Result, m.foundBy) // the same zone fields as the CLI's
	}
	m.scanView.perm.summarize(&t, m.scanView.aborted, m.scanView.errText)
	m.scanView.ptrp.summarize(&t, m.scanView.aborted, m.scanView.errText)
	t.PTRFound = m.foundBy[candidates.PTR]
	t.RecordsFound = m.foundBy[candidates.Records]
	// As the CLI's, with the resolver pool's accounting (#367).
	return report.Build(report.Run{
		Version:   m.opts.Version,
		Started:   m.started,
		Simulated: m.vals.Simulate,
		Seed:      m.seed,
		Resolver:  dns.DisplayServer(m.vals.DNSServer),
		RateLimit: m.vals.Rate,
	}, []output.TargetSummary{t}, m.pool, time.Since(m.started))
}

// reportOutputErr surfaces an output-file failure in the scan view.
func (m *Model) reportOutputErr(err error) {
	if err != nil {
		m.scanView.outputErr = true
		m.scanView.addMessage(errorStyle.Render("✗ output file incomplete: " + err.Error()))
	}
}

// View satisfies tea.Model. The TUI runs on the alternate screen.
func (m Model) View() tea.View {
	v := tea.NewView(m.content())
	v.AltScreen = true
	return v
}

// content renders the current screen.
func (m Model) content() string {
	switch m.state {
	case stateForm:
		return m.form.View()
	case stateScan:
		return m.scanView.View()
	}
	return ""
}

// listenForEvents returns a tea.Cmd that delivers the next scan.Event as an
// eventMsg.
func listenForEvents(events <-chan scan.Event) tea.Cmd {
	return func() tea.Msg {
		ev, ok := <-events
		if !ok {
			// scan.Run always sends EventDone before closing (#99), and the
			// listener is not re-armed after it; a closed channel is defensive.
			return eventMsg{scan.Event{Kind: scan.EventDone, Stopped: true}}
		}
		return eventMsg{ev}
	}
}

// eventMsg carries one engine event into Bubble Tea (#162).
type eventMsg struct{ scan.Event }
