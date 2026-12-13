// Package tui provides a Bubble Tea terminal UI for subenum.
package tui

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/TMHSDigital/subenum/data"
	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/checkpoint"
	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/labzone"
	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/passes"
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
	// labFound is every name the lab scan found, for its score (#593).
	labFound []string

	// Several targets (#531): ti is the one scanning, doneTargets the
	// summaries of those before it, anyFailed whether one of them failed.
	ti          int
	doneTargets []output.TargetSummary
	anyFailed   bool

	// progress is the stopped main pass, which "save progress" writes for
	// a resume (#609); nil when the scan cannot be continued.
	progress *checkpoint.Target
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
	// server, returning its address, the scenario's zone (for the lab
	// score, #593) and a function that shuts it down.
	StartLab func(name string) (addr string, zone *labzone.Zone, stop func(), err error)
	// LabWords is the lab wordlist, which a lab scans when the Wordlist
	// field is empty, as -simulate-zone does without -w.
	LabWords string
	// Seed is a simulated scan's seed (-seed); 0 picks a random one.
	Seed uint64
	// StateFile is where "save progress" writes a stopped scan's state
	// (-state); empty is DefaultStateFile (#609).
	StateFile string
	// Resume is the target of a saved state to continue, from
	// `subenum -tui -resume` (#609): the scan starts at once with the form
	// as Settings and Domain fill it, and goes on where that one stopped.
	Resume *checkpoint.Target
}

// New creates the root model starting on the form screen.
func New(opts Options) Model {
	saved, _ := loadSavedConfig()
	if opts.Resume != nil {
		// A resume's form is the stopped scan's: its arguments over the
		// built-in defaults, not the fields the last session remembered,
		// which the stopped scan may not have used (#609).
		saved = savedConfig{}
	}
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
// (#155), 143 or 130 if a signal stopped a scan midway (#572), else 0.
func Start(opts Options) int {
	p := tea.NewProgram(New(opts)) // View asks for the alternate screen
	return endProgram(p.Run())
}

// endProgram tidies up after the program ends and returns the exit code.
// Bubble Tea turns SIGTERM into a quit and SIGINT (a kill, not the
// terminal's ctrl+c, which is a key press) into ErrInterrupted, without the
// model seeing either. The model itself never quits while a scan runs, so a
// scan still running here was stopped by a signal: it is cancelled and the
// results found so far are kept in the Output File, as the CLI keeps them,
// with the CLI's exit code (#572).
func endProgram(final tea.Model, err error) int {
	m, ok := final.(Model)
	if !ok {
		if err != nil {
			return 1
		}
		return exitCode(final)
	}
	m.stopLab()
	if m.state == stateScan && !m.scanView.done {
		if m.loadCancel != nil {
			m.loadCancel()
		}
		if m.cancel != nil {
			m.cancel()
		}
		_ = m.finalizeOutput(true)
		if errors.Is(err, tea.ErrInterrupted) {
			return 130
		}
		if err == nil {
			return 143
		}
	}
	_ = m.finalizeOutput(false) // no hidden temp file is left behind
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
	if m, ok := final.(Model); ok && (m.scanView.failed() || m.scanView.outputErr || m.anyFailed) {
		return 1
	}
	return 0
}

// Init satisfies tea.Model.
func (m Model) Init() tea.Cmd {
	if m.opts.Resume != nil {
		// `subenum -tui -resume`: the scan goes on at once (#609).
		return tea.Batch(m.form.initCmd(), func() tea.Msg { return resumeStartMsg{} })
	}
	// Kick off cursor blink for the initially focused form field.
	return m.form.initCmd()
}

// resumeStartMsg starts the scan Options.Resume continues, as ctrl+r would.
type resumeStartMsg struct{}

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
			return m.run()
		}

	case resumeStartMsg:
		return m.run()

	case wordlistLoadedMsg:
		return m.loaded(msg)

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
	}

	var cmd tea.Cmd
	m.form, cmd = m.form.Update(msg)
	return m, cmd
}

// run starts the scan the form describes: ctrl+r, or a resume (#609).
func (m Model) run() (tea.Model, tea.Cmd) {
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

// loaded starts the scan once its wordlist and sources are in.
func (m Model) loaded(msg wordlistLoadedMsg) (tea.Model, tea.Cmd) {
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
			addr, zone, stop, err := o.StartLab(vals.lab)
			if err != nil {
				return wordlistLoadedMsg{ctx: ctx, cfg: vals, labErr: err}
			}
			vals.DNSServer, vals.ZoneServer, labStop = addr, addr, stop
			if !vals.hideLabScore {
				vals.labZone = zone
			}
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
		if (vals.nsecWalk || vals.nsec3Collect) && vals.MaxDuration > 0 {
			// Max Duration covers the walk and the collection, as
			// -max-duration does (#437, #477).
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
			var replayed bool
			if o.Resume != nil && o.Resume.Domain == vals.Domain {
				// A resume reuses what the sources gave the stopped scan (#609).
				msg.lookups, replayed = replayLookups(vals.sources, o.Resume.Sources)
			}
			if !replayed {
				msg.lookups = fetchSources(ctx, vals.Domain, vals.sources, o)
			}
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
			if vals.nsec3Collect && z.Chain != nil {
				// The candidates the chain holds are tested first and name
				// nsec3; none is added or skipped, as -nsec3-collect does
				// (#477, #608).
				entries, extra := msg.cands.Lists()
				first, matched, checked := passes.NSEC3Matches(ctx, vals.Domain, entries, extra, z.Chain, scan.Excluder(vals.Exclude))
				msg.cands.AddUnseeded(candidates.NSEC3, matched)
				z.first = first
				if all := len(entries) + len(extra); checked < all && ctx.Err() == nil {
					z.matchNotes = append(z.matchNotes, passes.NSEC3PartialNote(checked, all))
				}
				z.matchNotes = append(z.matchNotes, passes.NSEC3MatchedNote(len(first), vals.Domain))
			}
		}
		if srv {
			msg.srvNames, msg.srvAdded = len(candidates.ServiceNames()), added.ServiceNames
		}
		msg.entries, msg.extra = msg.cands.Lists()
		return msg
	}
}

// nsec3Chain is the chain NSEC3 Collect gathered, which narrows the
// permutation pass when it is complete (#608); nil without one.
func (m Model) nsec3Chain() *dns.NSEC3Chain {
	if m.zone == nil || !m.vals.nsec3Collect {
		return nil
	}
	return m.zone.Chain
}

// askingZone reports whether the scan asks the domain's name servers first:
// Zone Transfer, NSEC Walk or NSEC3 Collect is on, outside simulation mode, for a domain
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
	case vals.hosts != "":
		// Full host names, each looked up under the target it is under,
		// as -hosts does (#531).
		if err := wordlist.EachLineOf(vals.hosts, pr.Add); err != nil {
			return nil, 0, err
		}
		p := pr.Prepared()
		p.LimitTo(vals.targets)
		entries, _, skipped = p.For(vals.Domain)
		return entries, skipped, nil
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
	// The CLI's loader, so the field takes what -r does: a file, or an
	// inline list such as 1.1.1.1,8.8.8.8 (#491, #595).
	pool, err := dns.LoadPool(vals.resolvers, wordlist.ReadLines, vals.Timeout, vals.RatePerResolver)
	if fe := (*dns.PoolFileError)(nil); errors.As(err, &fe) {
		return nil, fmt.Errorf("cannot read resolver pool: %w", fe.Err)
	}
	if err != nil {
		return nil, fmt.Errorf("resolver pool: %w", err)
	}
	return pool, nil
}

func (m Model) beginScan(loaded wordlistLoadedMsg) (tea.Model, tea.Cmd) {
	vals := loaded.cfg
	// Create the context up front so cancel is always assigned to the model
	// before any early return. This satisfies static analysis tools that
	// require the cancellation function to be demonstrably reachable.
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel

	seed := rand.Uint64()
	if m.opts.Seed != 0 {
		seed = m.opts.Seed // -seed, which a resumed simulation needs (#609)
	}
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
	m.seed, m.started = seed, started
	m.doneTargets, m.ti, m.anyFailed = nil, 0, false
	return m.startTarget(ctx, loaded)
}

// startTarget scans one target of the run (#531): the first from
// beginScan, each later one when the one before it has ended. The results
// file, the seed and the start time are the run's.
func (m Model) startTarget(ctx context.Context, loaded wordlistLoadedMsg) (tea.Model, tea.Cmd) {
	vals, entries, skipped, pool := loaded.cfg, loaded.entries, loaded.skipped, loaded.pool
	seed := m.seed
	m.vals, m.final = vals, scan.Event{}
	m.lookups, m.cands, m.foundBy = loaded.lookups, loaded.cands, map[string]int{}
	m.entries, m.extra, m.names, m.pool, m.deadline, m.zone = entries, loaded.extra, nil, pool, time.Time{}, loaded.zone
	m.labFound = nil

	m.state = stateScan
	m.labStop = loaded.labStop
	prev := m.scanView
	m.scanView = newScanViewModel(m.width, m.height, vals.Simulate)
	m.scanView.lab = vals.lab
	if len(vals.targets) > 1 {
		// Several targets (#531): the results so far stay on screen, and
		// the header names the one scanning.
		m.scanView.target = fmt.Sprintf("%s (%d of %d)", vals.Domain, m.ti+1, len(vals.targets))
		if m.ti > 0 {
			m.scanView.carryResults(prev)
		}
	}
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
			m.scanView.addMessage(wildcardStyle.Render(fmt.Sprintf("⚠ %s; scanning without %s names", output.EscapeControl(l.Err), label)))
			continue
		case l.Truncated != "":
			m.scanView.addMessage(wildcardStyle.Render("⚠ " + output.EscapeControl(l.Truncated)))
		}
		m.scanView.addMessage(dimStyle.Render(passive.AddedLine(label, len(l.Names), vals.Domain, l.added)))
	}
	if vals.zoneLookup() && vals.Simulate {
		subject := "Zone Transfer and NSEC Walk are"
		switch {
		case !vals.axfr && !vals.nsecWalk:
			subject = "NSEC3 Collect is"
		case vals.nsec3Collect:
			subject = "Zone Transfer, NSEC Walk and NSEC3 Collect are"
		}
		m.scanView.addMessage(dimStyle.Render(report.SimulationNote(subject, false)))
	}
	// Same lines as the CLI's -axfr and -nsec-walk (#418).
	if z := m.zone; z != nil {
		for _, note := range z.notes {
			style := dimStyle
			if strings.HasPrefix(note, "Warning: ") || strings.HasPrefix(note, "Zone ") {
				style = wildcardStyle // a failure, or a zone anyone can list
			}
			m.scanView.addMessage(style.Render(output.EscapeControl(note)))
		}
		if vals.axfr && len(z.Allowed) > 0 {
			m.scanView.addMessage(dimStyle.Render(passive.AddedLine("Zone transfer", len(z.Names), vals.Domain, z.addedAXFR)))
		}
		if vals.nsecWalk && len(z.Walked) > 0 {
			m.scanView.addMessage(dimStyle.Render(passive.AddedLine("NSEC walk", len(z.Walked), vals.Domain, z.addedNSEC)))
		}
		for _, note := range z.matchNotes {
			m.scanView.addMessage(dimStyle.Render(note))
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
	if z := loaded.zone; z != nil {
		opts.First = z.first // the candidates the NSEC3 chain holds (#608)
	}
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
	m.progress = nil
	if t := m.opts.Resume; t != nil && t.Domain == vals.Domain {
		m.opts.Resume = nil // once: a new scan from the form starts afresh
		m.scanView.addMessage(dimStyle.Render(fmt.Sprintf("Resuming %s at candidate %d of %d (%d results restored)", vals.Domain, t.RootDone, len(entries)+len(loaded.extra), len(t.Results))))
		go resumeRun(ctx, cfg, t, events)
		return m, listenForEvents(events)
	}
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
		MultiTarget: len(vals.targets) > 1,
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
			if m.loadCancel != nil {
				// The next target is still loading (#531): stop there, and
				// finish the run with the targets already scanned.
				m.loadCancel()
				m.loadCancel = nil
				m.scanView.aborted = true
				m.finishRun()
				return m, nil
			}
			if m.cancel != nil {
				m.cancel()
			}
			// Mark the scan as aborted so the upcoming EventDone (scan.Run still
			// drains and emits EventDone) renders the "Aborted" status line.
			m.scanView.aborted = true
		case "p":
			if m.scanView.done && m.progress != nil {
				path := m.opts.StateFile
				if path == "" {
					path = DefaultStateFile
				}
				if line, err := m.saveProgress(path); err != nil {
					m.scanView.addMessage(errorStyle.Render("Cannot save progress: " + err.Error()))
				} else {
					m.scanView.addMessage(resultStyle.Render(line))
				}
			}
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

	case wordlistLoadedMsg:
		return m.targetLoaded(msg)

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
		return m, tea.Batch(svCmd, permutationCmd(m.vals.Domain, m.entries, m.extra, m.names, m.cands, m.nsec3Chain()))
	case ev.Kind == scan.EventDone && ev.Stopped && m.scanView.main == nil:
		// The scan stopped before testing candidates (an early error such as a
		// wildcard zone without Force, #99): close the file without finalizing,
		// mirroring the CLI, which skips Finish so no empty JSON array is written.
		if m.moreTargets() {
			// The run goes on with the next target, as -dL does (#531).
			next, cmd := m.nextTarget(ev.Event)
			return next, tea.Batch(svCmd, cmd)
		}
		m.final = ev.Event
		if len(m.doneTargets) > 0 {
			// Earlier targets wrote results: the file is finished with them.
			m.finishOutput(ev.Event)
			return m, svCmd
		}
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
		if m.moreTargets() {
			next, cmd := m.nextTarget(ev.Event)
			return next, tea.Batch(svCmd, cmd)
		}
		if m.canSaveProgress(ev.Event) {
			// A main pass stopped early can be continued (#609).
			t := m.progressTarget(ev.Event)
			m.progress = &t
			m.scanView.canSave = true
		}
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
	res.Target = m.vals.Domain // the target column, as the CLI's results carry (#531)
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
	if m.vals.labZone != nil {
		m.labFound = append(m.labFound, r.Subdomain) // every pass's, as the CLI scores (#593)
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
	if msg.narrowed != "" {
		sv.addMessage(dimStyle.Render("Permutation pass: " + msg.narrowed))
	}
	if len(msg.candidates) == 0 || sv.aborted {
		return m.afterPermutation()
	}
	for _, n := range passes.PermutationStart(msg.seeds, msg.tooLong, msg.capped) {
		sv.addMessage(dimStyle.Render("Permutation pass: " + n.Text))
	}
	// Max Names is one budget for the scan's passes, as -max-queries is on
	// the command line (#478): this pass tests what the main pass left, and
	// with nothing left its candidates count as skipped by the cap.
	left, ok := passes.Remaining(m.vals.MaxQueries, sv.main.Processed)
	if !ok {
		n := len(msg.candidates)
		sv.addMessage(dimStyle.Render("Permutation pass: " + passes.PermutationSpent(tuiTerms, m.vals.MaxQueries, n)))
		sv.perm.done, sv.perm.final = true, passes.Untested(n)
		sv.sumPasses()
		return m.afterPermutation()
	}
	sv.addMessage(dimStyle.Render("Permutation pass: " + passes.PermutationRun(len(msg.candidates), msg.seeds)))
	sv.processed, sv.total, sv.eta, sv.etaText = 0, int64(len(msg.candidates)), nil, ""

	// The command line's flat pass (#506): one level deep, follow-records
	// off, the main pass's wildcard check (#464), what it left of Max Names.
	opts := m.vals.options(msg.candidates, m.seed)
	opts.Config = passes.Flat(opts.Config, msg.candidates, left, sv.main.WildcardCheck)
	opts.Pool, opts.Deadline = m.pool, m.deadline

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
	if m.moreTargets() {
		return m.nextTarget(*sv.main)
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
		if m.moreTargets() {
			return m.nextTarget(*sv.main)
		}
		sv.done = true
		m.finishOutput(*sv.main)
		return m, nil
	}
	note := func(format string, a ...any) {
		sv.addMessage(dimStyle.Render("PTR pass: " + fmt.Sprintf(format, a...)))
	}
	if msg.addresses == 0 {
		if !sv.aborted {
			note("%s", passes.PTRNoAddresses)
		}
		return end()
	}
	lk := msg.lookups
	sv.ptrp = &ptrPass{addresses: lk.Asked, queries: lk.Queries, candidates: len(msg.candidates), expired: lk.Expired, failed: lk.Failed}
	for _, n := range passes.PTRLookups(tuiTerms, lk, msg.addresses, m.vals.MaxQueries) {
		note("%s", n.Text)
	}
	if sv.aborted {
		return end()
	}
	note("%s", passes.PTRNames(lk, len(msg.candidates), m.vals.Domain))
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
	left, ok := passes.Remaining(m.vals.MaxQueries, spent)
	if !ok {
		n := len(msg.candidates)
		note("%s", passes.PTRSpent(tuiTerms, m.vals.MaxQueries, n))
		sv.ptrp.done, sv.ptrp.final = true, passes.Untested(n)
		sv.sumPasses()
		return end()
	}
	sv.processed, sv.total, sv.eta, sv.etaText = 0, int64(len(msg.candidates)), nil, ""

	// The command line's flat pass (#506), with the wildcard check of the
	// passes before it (#464).
	opts := m.vals.options(msg.candidates, m.seed)
	opts.Config = passes.Flat(opts.Config, msg.candidates, left, wildcard)
	opts.Pool, opts.Deadline = m.pool, m.deadline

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
	if s := summary.Targets[len(summary.Targets)-1].Lab; s != nil {
		for _, line := range s.Lines(m.vals.Domain) {
			m.scanView.addMessage(dimStyle.Render(line))
		}
	}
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
	targets := append(slices.Clone(m.doneTargets), m.summaryTarget(final))
	// As the CLI's, with the resolver pool's accounting (#367).
	return report.Build(m.reportRun(), targets, m.pool, time.Since(m.started))
}

// reportRun is the run part of the run-quality report, as the CLI's: a lab
// run names its scenario, so the report does not read as a live scan of the
// lab's loopback server (#593).
func (m *Model) reportRun() report.Run {
	return report.Run{
		Version:   m.opts.Version,
		Started:   m.started,
		Simulated: m.vals.Simulate,
		Seed:      m.seed,
		Resolver:  dns.DisplayServer(m.vals.DNSServer),
		Zone:      m.vals.lab,
		RateLimit: m.vals.Rate,
	}
}

// summaryTarget is the scanning target's part of the run-quality report.
func (m *Model) summaryTarget(final scan.Event) output.TargetSummary {
	status := report.StatusOK
	switch {
	case m.scanView.failed():
		status = report.StatusFailed
	case m.scanView.aborted:
		status = report.StatusInterrupted
	}
	// A scan that stopped before testing its candidates did not run to
	// completion: its zero counts are no verdict, as on the command line
	// (#575).
	t := report.Target(m.vals.Domain, status, m.scanView.errText, !m.scanView.stopped, final, settingLabel)
	lookups := make([]passive.Lookup, len(m.lookups))
	for i, l := range m.lookups {
		lookups[i] = l.Lookup
	}
	report.Sources(&t, lookups, m.foundBy)
	if z := m.zone; z != nil {
		report.Zone(&t, z.Result, m.foundBy) // the same zone fields as the CLI's
		report.NSEC3(&t, z.Chain, z.CollectStop, len(z.first), m.foundBy)
	}
	m.scanView.perm.summarize(&t, m.scanView.aborted, m.scanView.errText)
	m.scanView.ptrp.summarize(&t, m.scanView.aborted, m.scanView.errText)
	t.PTRFound = m.foundBy[candidates.PTR]
	t.RecordsFound = m.foundBy[candidates.Records]
	report.Inputs(&t) // a failed source lowers the verdict (#563)
	t.Lab = m.labScore()
	return t
}

// labScore scores a lab scan that ran against the names its scenario
// defines, as the CLI's -lab-score does; nil outside a lab, with Hide Lab
// Score, or for a scan that stopped before testing anything (#593).
func (m *Model) labScore() *labzone.Score {
	if m.vals.labZone == nil || m.scanView.stopped {
		return nil
	}
	score := m.vals.labZone.Score(m.vals.Domain, m.labFound, scan.Excluder(m.vals.Exclude))
	return &score
}

// moreTargets reports whether the run goes on to another target after the
// one scanning: there is one, and the user did not stop the scan (#531).
func (m *Model) moreTargets() bool {
	return m.ti+1 < len(m.vals.targets) && !m.scanView.aborted
}

// nextTarget records the target that ended, with final as its last event,
// and loads the next one; startTarget runs when it is loaded (#531).
func (m Model) nextTarget(final scan.Event) (tea.Model, tea.Cmd) {
	m.doneTargets = append(m.doneTargets, m.summaryTarget(final))
	m.anyFailed = m.anyFailed || m.scanView.failed()
	m.ti++
	vals := m.vals
	vals.Domain = vals.targets[m.ti]
	m.vals = vals
	m.scanView.addMessage(dimStyle.Render(fmt.Sprintf("Next target: %s (%d of %d)", vals.Domain, m.ti+1, len(vals.targets))))
	ctx, cancel := context.WithCancel(context.Background())
	m.loadCancel = cancel
	return m, loadWordlistCmd(ctx, vals, m.opts)
}

// targetLoaded starts the next target once its wordlist, sources and zone
// are in. One that cannot start is recorded as failed, and the run goes on
// to the one after it, as -dL does (#531).
func (m Model) targetLoaded(msg wordlistLoadedMsg) (tea.Model, tea.Cmd) {
	if m.loadCancel == nil || msg.ctx != nil && msg.ctx.Err() != nil {
		return m, nil // no target is loading: a stale load
	}
	m.loadCancel()
	m.loadCancel = nil
	reason := ""
	switch {
	case msg.err != nil:
		reason = "cannot read the wordlist or hosts file: " + msg.err.Error()
	case msg.poolErr != nil:
		reason = msg.poolErr.Error()
	case len(msg.entries)+len(msg.extra) == 0:
		reason = "no names to test under this target"
	}
	if reason == "" {
		ctx, cancel := context.WithCancel(context.Background())
		if m.cancel != nil {
			m.cancel()
		}
		m.cancel = cancel
		return m.startTarget(ctx, msg)
	}
	m.scanView.addMessage(errorStyle.Render(fmt.Sprintf("✗ %s: %s", msg.cfg.Domain, reason)))
	m.doneTargets = append(m.doneTargets, report.Target(msg.cfg.Domain, report.StatusFailed, reason, false, scan.Event{}, settingLabel))
	m.anyFailed = true
	if m.ti+1 < len(m.vals.targets) {
		m.ti++
		vals := m.vals
		vals.Domain = vals.targets[m.ti]
		m.vals = vals
		ctx, cancel := context.WithCancel(context.Background())
		m.loadCancel = cancel
		return m, loadWordlistCmd(ctx, vals, m.opts)
	}
	m.finishRun()
	return m, nil
}

// finishRun ends a run whose last target never started its scan: the
// results file and the report hold the targets before it (#531).
func (m *Model) finishRun() {
	m.scanView.done = true
	summary := report.Build(m.reportRun(), m.doneTargets, m.pool, time.Since(m.started))
	if m.out != nil {
		m.out.Summary(summary)
	}
	m.reportOutputErr(m.finalizeOutput(true))
	m.writeStats(summary)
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

// tuiTerms name the settings in the pass notices by their form labels.
var tuiTerms = passes.Terms{
	MaxQueries:  settingLabel(scan.SettingMaxQueries),
	MaxDuration: settingLabel(scan.SettingMaxDuration),
	Exclude:     settingLabel(scan.SettingExclude),
}
