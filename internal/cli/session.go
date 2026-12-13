package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/checkpoint"
	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/labzone"
	"github.com/TMHSDigital/subenum/internal/output"
	"github.com/TMHSDigital/subenum/internal/passes"
	"github.com/TMHSDigital/subenum/internal/passive"
	"github.com/TMHSDigital/subenum/internal/report"
	"github.com/TMHSDigital/subenum/internal/scan"
	"github.com/TMHSDigital/subenum/internal/tui"
	"github.com/TMHSDigital/subenum/internal/wordlist"
)

// session is one CLI run: its flags and inputs, its writers, and what each
// target's scan produced. The phases of runWith are its methods, so per-run
// state is not threaded through helpers positionally (#158).
type session struct {
	a           runArgs
	args        []string     // the effective arguments (a -resume run's saved ones)
	resume      *resumeState // the state a -resume run continues; nil otherwise
	f           cliFlags
	fs          *flag.FlagSet
	labZone     *labzone.Zone // -simulate-zone's scenario, which -lab-score scores each target against (#529)
	positionals []string
	in          runtimeInputs
	format      output.Format
	logFormat   output.LogFormat  // -log-format (#198)
	logErr      error             // an invalid -log-format, reported by configure
	settings    map[string]string // effective settings, saved for -resume
	targets     []string
	words       *wordlist.Prepared
	deepWords   *wordlist.Prepared  // -recursive-w; nil means words (#403)
	permWords   []string            // -permute-w words; nil means the built-in list (#376)
	nameLines   []string            // the -names file's lines; nil without -names (#589)
	seeds       map[string]struct{} // -seeds names

	out     *output.Writer // stdout: every result, or under -diff the changes
	outputs []outputTarget // the -o files and their formats (#334)
	files   []resultFile   // the open -o files, each with the full current results
	diff    *differ
	failOn  failOn // -fail-on (#607)

	cur       targetRun       // the target being scanned; scanOneTarget replaces it per target (#473)
	takeovers []output.Result // every target's takeover candidates, for -sarif

	status        []report.Status
	results       []targetResult
	runs          []resultLog // results per target, for -resume state
	entryDigests  []string    // per target, for -resume state
	lastDigest    listDigest  // the wordlist hashed last, usually every target's
	failedTargets int
	anyDone       bool
	anyFailed     bool
	fileErr       bool // a file write error was reported
	keepBaseline  bool // an -o file is also the -diff, -seeds or -hosts file and a resume needs it unchanged
	started       time.Time
	signalCode    atomic.Int32 // 128+signum once a signal arrives
}

func runWith(a runArgs) (code int) {
	// completion, man (#88) and mcp (#131): handled before flag parsing.
	if len(a.args) > 0 && a.args[0] == "mcp" {
		return runMCP(a.args[1:], a.stdin, a.stdout, a.stderr)
	}
	if code, ok := runSubcommand(a.args, a.stdout, a.stderr); ok {
		return code
	}
	s := &session{a: a}
	if code, done := s.parse(); done {
		return code
	}
	domain, code, ok := s.configure()
	if !ok {
		return code
	}
	if s.targets, ok = loadTargets(s.f, &s.in, domain, s.out); !ok {
		return exitFailure
	}
	if s.f.simZone != "" {
		zone, stop, ok := startLabZone(&s.f, s.targets, s.out)
		if !ok {
			return exitFailure
		}
		defer stop()
		if s.f.labScore {
			s.labZone = zone
		}
	}
	if proxy := dns.DoHProxy(s.f.dnsServer); proxy != "" && !s.f.testMode {
		// The proxy sees the resolver's host, not the queries (#531).
		s.out.Info("DNS-over-HTTPS requests go through the proxy %s (HTTPS_PROXY); set NO_PROXY to reach %s directly", proxy, dns.DisplayServer(s.f.dnsServer))
	}
	if s.f.systemDNS && !s.f.verbose {
		// The verbose header names it too (#530).
		s.out.Info("DNS server: %s, the system resolver (-dns-server system)", dns.DisplayServer(s.f.dnsServer))
	}
	if s.f.verbose {
		targetDesc := s.targets[0]
		if len(s.targets) > 1 {
			targetDesc = fmt.Sprintf("%d domains from %s", len(s.targets), s.f.domainList)
		}
		logVerboseStart(s.f, targetDesc, s.in.maxAttempts, s.out)
	}
	// Seeds are read before the -o file is opened: a failure after opening
	// would return before its deferred Close is registered and leave the
	// temporary file behind (#212).
	if !s.loadInputs() || !s.loadSeeds() {
		return exitFailure
	}
	// Before the -o file is opened: a dry run writes no results (#192).
	if s.f.dryRun {
		return s.dryRun()
	}
	if !s.openOutputs() {
		return exitFailure
	}
	s.setProgress()
	if len(s.files) > 0 {
		// Runs after the final return value is chosen. A results file
		// replaces an existing one only if a scan finished (#52); a failed
		// flush, close or rename means it is incomplete, so it must turn a
		// successful exit into a failure (#30). bufio errors are sticky, so a
		// failure already reported by Finish is not printed twice.
		defer func() {
			for _, rf := range s.files {
				keep := s.keepBaseline && s.resumeInput(rf.path) != ""
				if err := rf.file.Close(s.anyDone && !keep); err != nil {
					if !rf.reported {
						s.out.Error("writing output file: %v", err)
					}
					if code == 0 {
						code = 1
					}
				}
			}
		}()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopSignals := s.handleSignals(ctx, cancel)
	defer stopSignals()

	s.scanAll(ctx)
	return s.finish(ctx)
}

// parse reads the command line. done means the run ends here with code: a
// usage error, or -h, -tui, -print-config or -version.
func (s *session) parse() (code int, done bool) {
	a := s.a
	args, resume, resumeErr := resumeArgs(a.args)
	if resumeErr != nil {
		_, _ = fmt.Fprintf(a.stderr, "Error: %v\n", resumeErr)
		return exitUsage, true
	}
	defaults := newDefaultsLoader()
	if path, ok := configArg(args); ok {
		// -config names the file in place of $SUBENUM_CONFIG and the
		// per-user one (#531). An empty one would silently read neither
		// (#557).
		if strings.TrimSpace(path) == "" {
			_, _ = fmt.Fprintln(a.stderr, "Error: -config needs a file name")
			return exitUsage, true
		}
		defaults.path, defaults.chosen = path, true
	}
	// The FlagSet's own messages are held back until -log-format is known:
	// under json a parse error becomes one JSON line instead (#198).
	var flagOut bytes.Buffer
	f, positionals, fs, parseErr := parseFlagsWith(args, defaults.apply, &flagOut)
	fs.SetOutput(a.stderr)
	s.args, s.resume, s.f, s.fs, s.positionals = args, resume, f, fs, positionals
	s.in = runtimeInputs{stdin: a.stdin, defaults: defaults}
	s.logFormat, s.logErr = output.ParseLogFormat(f.logFormat)
	diag := s.wire(output.New(nil, false, output.FormatText))
	logJSON := diag.LogJSON()
	if !logJSON || errors.Is(parseErr, flag.ErrHelp) {
		_, _ = flagOut.WriteTo(a.stderr) // -h output is help text, not a diagnostic
	}
	if errors.Is(parseErr, errConfig) {
		// -version, -print-config and -tui stay usable with a broken config,
		// so the bad value can be found and fixed (#116).
		if !f.showVersion && !f.printConfig && !f.tui {
			diag.Error("%v", parseErr)
			return exitUsage, true
		}
		diag.Notice("Warning: %v", parseErr)
		parseErr = nil
	}
	if parseErr != nil {
		// The FlagSet has already printed the error and usage, unless the
		// diagnostics are JSON.
		if errors.Is(parseErr, flag.ErrHelp) {
			return exitOK, true
		}
		if logJSON {
			diag.Error("%v", parseErr)
		}
		return exitUsage, true
	}

	// -tui counts only as a real flag, not as the value of another flag
	// (-o -tui) or an argument after "--" (#58).
	if f.tui {
		// The form's Lab Scenario field offers the built-in scenarios
		// (#528); a scenario file it cannot show is refused, never dropped
		// for a live scan (#356).
		if _, ok := builtinLab(f.simZone); f.simZone != "" && !ok {
			diag.Error("-tui runs only the built-in lab scenarios (%s), and %s names a scenario file: run the lab without -tui", strings.Join(labScenarios(), ", "), defaults.describe(fs, "simulate-zone"))
			return exitUsage, true
		}
		opts := tuiOptions(f, fs, positionals, defaults, diag)
		if resume != nil {
			// `subenum -tui -resume`: the form is the stopped scan's, and
			// the TUI goes on where it stopped (#609).
			t, err := tuiResumeTarget(resume, f, fs, defaults)
			if err != nil {
				diag.Error("cannot resume in the TUI: %v", err)
				return exitUsage, true
			}
			opts.Resume = t
		}
		return tui.Start(opts), true
	}

	if f.printConfig || f.verbose {
		for _, msg := range defaults.unknownEnv(fs) {
			diag.Notice("Note: %s", msg)
		}
	}
	if f.printConfig {
		defaults.printConfig(a.stdout, fs, printConfigNotes(f))
		return exitOK, true
	}

	// -version answers before anything else prints, banners included (#58).
	if f.showVersion {
		_, _ = fmt.Fprintln(a.stdout, formatVersion())
		return exitOK, true
	}
	return exitOK, false
}

// tuiOptions pre-fills the TUI form from the command line (#195): the domain
// argument and every flag the form has a field for, over SUBENUM_* and config
// file values, and the -exclude-file lines in the Exclude field (#418). Flags
// the form has no field for are named in a warning, as are extra domain
// arguments and extra -w files (the form takes one wordlist). The warnings go
// to stderr and onto the form, which covers the terminal (#418).
func tuiOptions(f cliFlags, fs *flag.FlagSet, positionals []string, defaults *defaultsLoader, diag *output.Writer) tui.Options {
	settings := defaults.settings(fs)
	opts := tui.Options{Version: resolveVersion(), Settings: settings, Labs: labScenarios(), StartLab: startTUILab, LabWords: strings.Join(labWords(), "\n")}
	warn := func(format string, a ...any) {
		msg := fmt.Sprintf(format, a...)
		diag.Notice("Warning: %s", msg)
		opts.Warnings = append(opts.Warnings, msg)
	}
	wired := map[string]bool{}
	for _, name := range tui.Flags() {
		wired[name] = true
	}
	var ignored []string
	fs.Visit(func(fl *flag.Flag) {
		switch {
		case fl.Name == "tui", fl.Name == "ct": // -ct goes to Sources, below
		case fl.Name == "exclude-file": // read into Exclude, below
		case fl.Name == "dL": // the Domain field's @file form, below (#531)
		case fl.Name == "seed": // a simulated scan's seed, as on the command line (#609)
			opts.Seed = f.seed
		case fl.Name == "state": // where "save progress" writes (#609)
			opts.StateFile = f.stateFile
		case wired[fl.Name]:
			settings[fl.Name] = fl.Value.String()
		default:
			ignored = append(ignored, "-"+fl.Name)
		}
	})
	if v, ok := settings["simulate-zone"]; ok {
		// The field shows the scenario's full name (#528); the checks
		// above refused one that is not built in.
		if name, builtin := builtinLab(v); builtin {
			settings["simulate-zone"] = name
		} else {
			delete(settings, "simulate-zone")
		}
	}
	if f.ct {
		// The form has no -ct field: -ct is the ct source of -sources, which
		// the Sources field takes (#348).
		sources := strings.Split(settings["sources"], ",")
		if !slices.Contains(sources, "ct") {
			settings["sources"] = strings.Trim(settings["sources"]+",ct", ",")
		}
	}
	if f.excludeFile != "" {
		// The form has no -exclude-file field: its patterns join -exclude's
		// in the Exclude field, so the form shows the whole scope (#418).
		if f.excludeFile == wordlist.Stdin {
			warn("the TUI cannot read -exclude-file from standard input; ignored")
		} else if patterns, err := loadExcludes(f, &runtimeInputs{}); err != nil {
			warn("cannot read -exclude-file: %v; ignored", err)
		} else if len(patterns) > 0 {
			settings["exclude"] = strings.Join(patterns, ",")
		}
	}
	if len(f.wordlists.paths) > 1 {
		settings["w"] = f.wordlists.paths[0]
		warn("the TUI takes one wordlist; using %s", f.wordlists.paths[0])
	}
	if len(f.outputs.specs) > 0 {
		// The form has one output file and one format (#334).
		format, path := splitOutputSpec(f.outputs.specs[0])
		settings["o"] = path
		if format != "" {
			settings["format"] = format
		}
		if len(f.outputs.specs) > 1 {
			warn("the TUI takes one output file; using %s", path)
		}
	}
	if f.domainList != "" {
		// -dL is the Domain field's @file form (#531).
		if f.domainList == wordlist.Stdin {
			warn("the TUI cannot read -dL from standard input; ignored")
		} else {
			opts.Domain = "@" + f.domainList
		}
	}
	if len(positionals) > 0 {
		opts.Domain = positionals[0]
	}
	if len(positionals) > 1 {
		ignored = append(ignored, positionals[1:]...)
	}
	if len(ignored) > 0 {
		warn("-tui has no form field for %s; ignored", strings.Join(ignored, " "))
	}
	return opts
}

// wire points w at the run's injected streams.
func (s *session) wire(w *output.Writer) *output.Writer {
	w.SetStdout(s.a.stdout)
	w.SetStderr(s.a.stderr)
	w.SetLogFormat(s.logFormat)
	return w
}

// configure resolves the flags into the run's inputs and checks them. On
// failure it has reported the error and returns the exit code.
func (s *session) configure() (domain string, code int, ok bool) {
	f, fs := &s.f, s.fs
	format, formatErr := output.ParseFormat(f.format)
	recordTypes, typesErr := dns.ParseTypes(f.recordTypes)
	maxAttempts, fromRetries, err := effectiveAttempts(f.attempts, f.retries, s.in.defaults.source(fs, "attempts"), s.in.defaults.source(fs, "retries"))
	s.format, s.in.recordTypes, s.in.maxAttempts = format, recordTypes, maxAttempts
	// Every writer of the run uses the injected streams.
	out := s.wire(output.New(nil, f.testMode, format))
	s.out = out
	out.SetQuiet(f.silent)
	if fromRetries {
		out.Info("Warning: -retries is deprecated, use -attempts instead") // quiet under -silent (#166)
	}
	if formatErr != nil {
		out.Error("%v", formatErr)
		return "", exitUsage, false
	}
	outputs, outputsErr := parseOutputs(f.outputs.specs, format, s.in.defaults.source(fs, "format") != sourceDefault, out.Info)
	if outputsErr == nil {
		outputsErr = checkOutputFiles(*f, outputs)
	}
	if outputsErr != nil {
		out.Error("%v", outputsErr)
		return "", exitUsage, false
	}
	s.outputs = outputs
	if s.logErr != nil {
		out.Error("%v", s.logErr)
		return "", exitUsage, false
	}
	if typesErr != nil {
		out.Error("%v", typesErr)
		return "", exitUsage, false
	}
	if f.sarifFile != "" && !dns.HintsTakeover(recordTypes) {
		out.Info("Note: -sarif lists takeover candidates, which need CNAME, NS, SRV or HTTPS lookups; add -type A,AAAA,CNAME")
	}
	if err != nil {
		out.Error("%v", err)
		return "", exitUsage, false
	}

	yieldDefaults(f, s.positionals, fs, s.in.defaults, out)
	if !validateArgs(*f, s.positionals, fs, out) {
		return "", exitUsage, false
	}
	excludes, err := loadExcludes(*f, &s.in)
	if err != nil {
		out.Error("reading -exclude-file: %v", err)
		return "", exitFailure, false
	}
	s.in.excludes = excludes
	providers, err := loadTakeoverProviders(*f, &s.in)
	if err != nil {
		out.Error("%v", err)
		return "", exitUsage, false
	}
	s.in.providers = providers
	if f.providersFile != "" && !slices.Contains(recordTypes, "CNAME") {
		out.Info("Note: -takeover-providers matches CNAME targets; add -type A,AAAA,CNAME")
	}
	sources, err := passive.ParseList(f.sources)
	if err != nil {
		out.Error("-sources: %v", err)
		return "", exitUsage, false
	}
	if s.failOn, err = parseFailOn(f.failOn); err != nil {
		out.Error("%v", err)
		return "", exitUsage, false
	}
	if f.ct && !slices.Contains(sources, "ct") {
		sources = append([]string{"ct"}, sources...) // -ct is -sources ct; ct runs first
	}
	s.in.sources = sources

	// Arguments are checked before any banner is printed or the resolver list
	// is read, so a usage error is the first thing a user sees (#120).
	domain, ok = validateFlags(*f, &s.in, s.positionals, fs, out)
	if !ok {
		return "", exitUsage, false
	}
	if f.testMode {
		s.announceSimulation()
	}

	pool, poolCode := loadPool(*f, &s.in, out)
	if poolCode != exitOK {
		return "", poolCode, false
	}
	s.in.pool = pool
	return domain, exitOK, true
}

// announceSimulation picks the simulation seed and prints the banner.
func (s *session) announceSimulation() {
	f, out := &s.f, s.out
	if f.seed == 0 {
		f.seed = rand.Uint64()
	}
	if f.silent || out.LogJSON() {
		// JSON diagnostics get this one event in place of the banner (#198).
		out.NoticeOf("simulation", "SIMULATION MODE: results are artificially generated (seed %d)", f.seed)
	}
	if !out.LogJSON() {
		out.Info("")
		out.Info("╔════════════════════════════════════════════════════════════════════╗")
		out.Info("║  SIMULATION MODE ACTIVE - NO ACTUAL DNS QUERIES WILL BE PERFORMED  ║")
		out.Info("║  Results are artificially generated for educational purposes only  ║")
		out.Info("╚════════════════════════════════════════════════════════════════════╝")
		out.Info("Simulation seed: %d (pass -seed %d to reproduce these results)", f.seed, f.seed)
		out.Info("")
	}
	if len(s.in.sources) > 0 {
		// Passive sources are HTTPS requests (crt.sh, the Wayback Machine,
		// Cert Spotter):
		// they would send the target off the machine despite the banner
		// above (#150, #193).
		which := "-sources is"
		switch {
		case f.ct && f.sources == "":
			which = "-ct is"
		case f.ct:
			which = "-ct and -sources are"
		}
		out.Info("%s", report.SimulationNote(which, true))
		f.ct, s.in.sources = false, nil
	}
	if f.axfr {
		out.Info("%s", report.SimulationNote("-axfr is", false))
		f.axfr = false
	}
	if f.nsecWalk {
		out.Info("%s", report.SimulationNote("-nsec-walk is", false))
		f.nsecWalk = false
	}
	if f.nsec3Collect {
		out.Info("%s", report.SimulationNote("-nsec3-collect is", false))
		f.nsec3Collect = false
	}
}

// loadInputs checks a -resume run against its inputs and reads the wordlist
// and the -diff file. It runs before the output file is created, so a bad -w
// path does not truncate an existing -o target.
func (s *session) loadInputs() bool {
	f, out := s.f, s.out
	// The wordlist is read once (stdin can only be read once) and normalized
	// per target, since the name-length limit depends on the domain.
	if len(f.wordlists.paths) == 0 && f.hostsFile == "" && !f.permuteOnly && !f.noWordlist {
		out.Info("No -w given: using the %s. Pass -w for a larger or target-specific list.", defaultWordlistName(f))
	}
	s.settings = effectiveSettings(s.fs)
	if s.resume != nil {
		if err := s.resume.checkInputs(f); err != nil {
			out.Error("cannot resume: %v", err)
			return false
		}
		if err := s.resume.checkSettings(s.fs, s.in.defaults); err != nil {
			out.Error("cannot resume: %v", err)
			return false
		}
		if n := s.resume.sanitize(s.in.excludes); n > 0 {
			out.Info("Warning: dropped %d entries of the resume state that are not names under their target, are excluded, or hold values subenum does not write", n)
		}
		out.Info("Resuming the stopped run of: subenum %s", strings.Join(displayArgs(s.args), " "))
	}
	// Normalized once, while it is read, for every target; per target only
	// the name-length limit differs (#182, #248).
	words, err := prepareWordlist(f, &s.in)
	if err != nil {
		out.Error("reading wordlist file: %v", err)
		return false
	}
	s.words = words
	if s.deepWords, err = prepareDeepWordlist(f, &s.in); err != nil {
		out.Error("reading -recursive-w file: %v", err)
		return false
	}
	if s.deepWords != nil {
		if probe, _, _ := s.deepWords.For(""); len(probe) == 0 {
			out.Error("-recursive-w %s has no valid entries", f.deepWords.describe())
			return false
		}
	}
	if f.namesFile != "" {
		if s.nameLines, err = s.in.readLines(f.namesFile); err != nil {
			out.Error("reading -names file: %v", err)
			return false
		}
		if n := namesOutside(s.nameLines, s.targets); n > 0 {
			out.Info("Note: %d -names lines are not valid names under any of the targets; skipped them", n)
		}
	}
	if s.permWords, err = preparePermuteWords(f, &s.in); err != nil {
		out.Error("reading -permute-w file: %v", err)
		return false
	}
	if s.permWords != nil && len(s.permWords) == 0 {
		out.Error("-permute-w %s has no valid entries", f.permuteWords.describe())
		return false
	}
	if probe, _, _ := s.words.For(""); len(probe) == 0 && !f.permuteOnly && !f.noWordlist {
		if f.hostsFile != "" {
			out.Error("-hosts %s has no valid host names", f.hostsFile)
		} else {
			out.Error("wordlist %s has no valid entries", f.wordlists.describe())
		}
		return false
	}
	if f.hostsFile != "" {
		// Each target looks up only the names under it; the rest are out of
		// scope and never queried (#351).
		s.words.LimitTo(s.targets)
		if n := s.words.Outside(); n > 0 {
			out.Info("Note: %d -hosts names are under none of the targets; skipped them", n)
		}
	}
	if s.resume != nil {
		// The bundled wordlist changes with the binary, so the file digests
		// alone cannot tell that a saved position still means the same entry.
		for _, target := range s.targets {
			if t := s.resume.target(target); t != nil && !t.Done && t.Entries != "" {
				if entries, _, _ := s.words.For(target); s.digest(entries) != t.Entries {
					out.Error("cannot resume: the wordlist for %s changed since the stopped run (a different -w file or subenum version); start a new scan instead", target)
					return false
				}
			}
		}
	}

	if f.diff != "" {
		previous, err := loadBaseline(f.diff, f.diffRecords)
		if err != nil {
			out.Error("reading -diff file: %v", err)
			return false
		}
		s.diff = &differ{previous: previous.names, current: map[string]struct{}{}, firstSeen: previous.firstSeen, lastSeen: previous.lastSeen}
		if f.diffRecords && !s.diff.withRecords(previous, s.in.recordTypes) {
			out.Info("Note: -diff-records: %s has no records (text format), so only names are compared; save results with -format jsonl, json or csv", f.diff)
		}
	}
	return true
}

// resultFile is one open -o file and the writer that renders into it.
type resultFile struct {
	path     string
	file     *output.File
	w        *output.Writer
	reported bool // a write error was already reported by Finish
}

// openOutputs creates the -o files and sets up the result writers. Each file
// gets the full current results in its own format; in -diff mode stdout
// carries only the changes, and each file is ready to be the next run's
// -diff input (#84).
func (s *session) openOutputs() bool {
	f := s.f
	writers := []*output.Writer{s.out}
	for _, t := range s.outputs {
		file, err := output.CreateFile(t.path)
		if err != nil {
			s.out.Error("creating output file: %v", err)
			for _, rf := range s.files {
				_ = rf.file.Close(false) // leave no temporary file behind (#212)
			}
			s.files = nil
			return false
		}
		w := s.wire(output.NewFile(file.Writer, f.testMode, t.format))
		s.files = append(s.files, resultFile{path: t.path, file: file, w: w})
		writers = append(writers, w)
	}
	// Bare names when piped or -silent (no "Found:" banner), human-friendly
	// on a terminal.
	// A real run dates what it finds (#420); simulated and lab runs do not,
	// so a seeded run's output stays the same byte for byte. The TUI's
	// files take the same options (#520).
	scanFile := output.ScanFile{Types: s.in.recordTypes, Seed: f.seed, Live: !f.testMode && f.simZone == "", At: s.a.clock(), MultiTarget: f.domainList != ""}
	if s.diff != nil {
		scanFile.FirstSeen = s.diff.firstSeen
	}
	opts := output.ScanResultOptions(scanFile)
	opts.Plain = f.silent || !isTerminal(s.a.stdout)
	opts.ShowRecords = f.showRecords
	for _, w := range writers {
		o := opts
		// In -diff mode stdout carries only the changes; each file holds
		// the full current results, the next run's -diff input (#84).
		o.Diff = w == s.out && s.diff != nil
		w.Configure(o)
		w.SetQuiet(f.silent)
	}
	return true
}

// loadSeeds reads the -seeds file, which implies -permute.
func (s *session) loadSeeds() bool {
	if s.f.seedsFile == "" {
		return true
	}
	s.f.permute = true
	seeds, err := loadPrevious(s.f.seedsFile)
	if err != nil {
		s.out.Error("reading -seeds file: %v", err)
		return false
	}
	s.seeds = seeds
	return true
}

// setProgress decides how progress is shown. A carriage-return progress line
// only makes sense on a terminal. When stderr is a pipe or file (2>&1, tee,
// CI logs) progress is off unless -progress was given explicitly, and then
// printed as whole lines (#78). SUBENUM_PROGRESS or a config value counts as
// explicit too (#116).
func (s *session) setProgress() {
	if s.f.silent {
		s.f.showProgress = false
	}
	// JSON diagnostics are for machines, like a piped stderr: progress events
	// only when -progress is given explicitly (#198).
	if !isTerminal(s.a.stderr) || s.out.LogJSON() {
		if s.in.defaults.source(s.fs, "progress") != sourceDefault {
			s.out.SetProgressLines(true)
		} else {
			s.f.showProgress = false
		}
	}
}

// handleSignals cancels the run on an interrupt, SIGTERM or (on Unix) SIGHUP
// and records the exit code for it. The returned stop ends the signal
// handling.
func (s *session) handleSignals(ctx context.Context, cancel context.CancelFunc) (stop func()) {
	sigCh := make(chan os.Signal, 1)
	if s.a.signals != nil {
		sigCh = s.a.signals // tests deliver an interrupt on any OS
	}
	signal.Notify(sigCh, append([]os.Signal{os.Interrupt, syscall.SIGTERM}, hangupSignals()...)...)
	if s.a.signalReady != nil {
		close(s.a.signalReady)
	}
	out := s.out
	go func() {
		select {
		case sig := <-sigCh:
			// Restore default handling so a second Ctrl+C force-quits a run
			// that is stuck draining (for example on a blocked stdout pipe).
			signal.Stop(sigCh)
			switch sig {
			case syscall.SIGTERM:
				out.Info("SIGTERM received, shutting down gracefully...")
				s.signalCode.Store(143)
			case syscall.SIGHUP:
				out.Info("SIGHUP received (terminal closed), shutting down gracefully...")
				s.signalCode.Store(129)
			default:
				out.Info("Interrupt received, shutting down gracefully (Ctrl+C again to force quit)...")
				s.signalCode.Store(130)
			}
			cancel()
		case <-ctx.Done():
		}
	}()
	return func() { signal.Stop(sigCh) }
}

// emitResult writes one found name: to the -o files and to stdout, or under
// -diff to stdout only when it changed. Names restored from a -resume state
// were already written.
func (s *session) emitResult(ev scan.Event, permutation bool) {
	s.emitFrom(ev, permutation, nil)
}

// emitFrom is emitResult for a result whose sources are known, such as a
// -ptr hit (#436); nil sources are worked out from the event.
func (s *session) emitFrom(ev scan.Event, permutation bool, sources []string) {
	if s.cur.restored[ev.Result.Subdomain] {
		s.cur.refound.Add(ev.Result)
		return
	}
	res := output.Result{Result: ev.Result, Permutation: permutation, Sources: candidates.FromPermute, Target: s.cur.target}
	switch {
	case sources != nil:
		res.Sources = sources
	case ev.Followed:
		res.Sources = candidates.FromRecords // a found name's record named it (#432)
	case !permutation:
		res.Sources = s.cur.cands.SourcesOf(res.Subdomain)
	}
	for _, src := range res.Sources {
		s.cur.foundBy[src]++
	}
	s.cur.log.add(res)
	if res.Takeover != "" {
		s.takeovers = append(s.takeovers, res)
	}
	for _, rf := range s.files {
		rf.w.Emit(res)
	}
	if s.diff == nil {
		s.out.Emit(res)
		return
	}
	if change, previous := s.diff.observe(res.Subdomain, res.Records, res.Partial); change != "" {
		res.Change, res.PreviousRecords = change, previous
		s.out.Emit(res)
	}
}

func (s *session) emitMain(ev scan.Event)        { s.emitResult(ev, false) }
func (s *session) emitPermutation(ev scan.Event) { s.emitResult(ev, true) }
func (s *session) emitPTR(ev scan.Event)         { s.emitFrom(ev, false, candidates.FromPTR) }

// scanAll scans every target in turn. Each target is an independent scan:
// its own preflight, wildcard check, -max-queries budget, -rate limiter and
// reliability guard. Results share one writer, so -format json is a single
// array and CSV has a single header.
func (s *session) scanAll(ctx context.Context) {
	n := len(s.targets)
	s.status = make([]report.Status, n)
	s.results = make([]targetResult, n)
	s.runs = make([]resultLog, n)
	s.entryDigests = make([]string, n)
	s.started = time.Now()
	if s.f.maxDuration > 0 {
		// One budget for the whole run: under -dL, later targets get what
		// earlier ones left, and report what they skipped (#190).
		s.in.deadline = s.started.Add(s.f.maxDuration)
	}
	// The next target's passive sources and zone transfer are fetched while
	// this one scans (#365); the fetch is cancelled once the targets end.
	aheadCtx, stopAhead := context.WithCancel(ctx)
	la := &lookahead{ctx: aheadCtx}
	for i, target := range s.targets {
		if ctx.Err() != nil || !s.scanOneTarget(ctx, i, target, la) {
			break
		}
	}
	stopAhead()
	la.discard()
	if n > 1 {
		s.out.Info("Targets:")
		for i, target := range s.targets {
			s.out.Info("  %-8s %s", s.status[i].Label(), target)
		}
	}
}

// scanOneTarget runs target's passes in order: prepare its candidates,
// restore what an interrupted run saved for it or run the main pass, then
// the -permute and -ptr passes when the ones before them allow. It reports
// whether to go on: after a reliability abort the resolver is overloaded,
// so the remaining targets are skipped rather than sent to it too (#82).
// la holds the lookup fetched ahead for it, if any, and takes the next
// target's.
func (s *session) scanOneTarget(ctx context.Context, i int, target string, la *lookahead) (next bool) {
	out := s.out
	out.SetTarget(target) // JSON diagnostics name it (#198)
	defer out.SetTarget("")
	// Everything per target starts afresh, so nothing leaks from the
	// previous -dL target (#408, #473).
	s.cur = targetRun{target: target, restored: map[string]bool{}, foundBy: map[string]int{}}
	if len(s.targets) > 1 {
		out.Info("=== [%d/%d] %s ===", i+1, len(s.targets), target)
	}
	p, ok := s.prepareTarget(ctx, i, target, la)
	if !ok {
		return true
	}
	var mainSaved *resumePass
	restoredHits := 0 // permutation results restored from the state
	if p.saved != nil {
		var finished bool
		if mainSaved, restoredHits, finished = s.restoredTarget(ctx, i, &p); finished {
			return true
		}
	}
	var res targetResult
	switch {
	case p.saved != nil && p.saved.MainDone:
		// Scanning it again would re-expand every saved parent under
		// -recursive, and a name it found anew would change the permutation
		// candidates the saved position indexes (#358).
		res = targetResult{done: true, final: mainSaved.Event()}
	case s.f.permuteOnly:
		// -permute-only has no main pass: the -seeds permutations are the
		// run's only candidates (#376).
		res = targetResult{done: true, final: scan.Event{Kind: scan.EventDone}}
	default:
		res = s.mainPass(ctx, p.pass, mainSaved)
	}
	res.permuteOnly = s.f.permuteOnly
	// -permute: a second pass over permutations of what was found (#72),
	// skipped after an interrupt, a resolver abort or a spent time budget. Its seeds are the
	// main pass's names only, so a resumed pass rebuilds the same
	// candidate list, and it resumes from its own position (#107).
	if s.f.permute && s.passMayFollow(res) {
		in := permuteInput{target: target, entries: p.entries, extra: p.extra, nsec3: p.axfr.chain, found: s.cur.log.mainPassNames(), seeds: p.seeds, words: s.permWords, restoredHits: restoredHits,
			wildcard: res.final.WildcardCheck, spent: res.final.Processed}
		if p.saved != nil {
			in.prev = p.saved.Permute
		}
		res.permutation = runPermutationPass(ctx, s, in)
		if res.permutation == nil && s.f.permuteOnly {
			out.Info("Permutation pass for %s: no -seeds names under it; nothing to scan", target)
		}
		if perm := res.permutation; perm != nil && perm.pass.failed {
			res.failed = true
		}
	}
	// -ptr: the PTR records of the addresses found, then a pass over the
	// names under the target they give (#436), once the passes before it
	// finished. It is not resumed part way: a resumed run does it again.
	if s.f.ptr && p.inScope && !res.failed && s.passMayFollow(res) {
		fingerprints := [][]dns.Record{res.final.Stats.Fingerprint}
		wildcard := res.final.WildcardCheck
		spent := res.final.Processed // names tested so far, out of -max-queries (#478)
		if perm := res.permutation; perm != nil && perm.pass.done {
			spent += perm.pass.final.Processed
			fingerprints = append(fingerprints, perm.pass.final.Stats.Fingerprint)
			if perm.pass.final.WildcardCheck != nil {
				wildcard = perm.pass.final.WildcardCheck
			}
		}
		res.ptr = runPTRPass(ctx, s, target, spent, p.entries, p.extra, wildcard, fingerprints...)
		if res.ptr.pass.failed {
			res.failed = true
		}
	}
	res.sources = p.sources
	res.axfr = p.axfr
	res.foundBy = s.cur.foundBy
	if s.labZone != nil && res.done {
		score := s.labZone.Score(target, s.cur.log.allNames(), scan.Excluder(s.in.excludes))
		res.lab = &score
		printLabScore(target, res.lab, out)
	}
	return s.recordTarget(i, res)
}

// passMayFollow reports whether another pass of the target may run after
// the ones in res: none was interrupted, and each ran to its end
// (targetResult.complete).
func (s *session) passMayFollow(res targetResult) bool {
	return res.complete() && s.signalCode.Load() == 0
}

// targetPlan is what prepareTarget gathered for a target before its passes.
type targetPlan struct {
	entries []string            // the wordlist's entries for the target
	extra   []string            // the names the sources, the zone and -srv added, tried after entries
	seeds   map[string]struct{} // the -permute pass's seeds
	inScope bool                // -exclude does not rule the target out
	saved   *resumeTarget       // what an interrupted run saved for it, if anything
	sources []targetSource      // what each passive source gave
	axfr    targetAXFR          // what the zone transfer and the NSEC walk gave
	pass    scanPass            // the main pass
}

// prepareTarget assembles target's candidates: the wordlist's entries,
// then what the passive sources, the zone transfer, the NSEC walk and -srv
// add, in that order, which a resumed run rebuilds. ok is false when the
// target has nothing to scan; that failure is already recorded.
func (s *session) prepareTarget(ctx context.Context, i int, target string, la *lookahead) (p targetPlan, ok bool) {
	out := s.out
	entries, duplicates, skipped := s.words.For(target)
	if n := s.words.Suffixed(target); n > 0 && s.f.hostsFile == "" {
		out.Info("Note: %d wordlist entries ended in %s; used them as prefixes", n, target)
	}
	if skipped > 0 {
		out.Info("%s", wordlist.SkippedLine(skipped))
	}
	if s.f.verbose && !s.f.permuteOnly && !s.f.noWordlist {
		out.Info("Total wordlist entries: %d", len(entries))
		if duplicates > 0 {
			out.Info("Removed %d duplicate wordlist entries", duplicates)
		}
	}
	if len(entries) == 0 && !s.f.permuteOnly && !s.f.noWordlist {
		reason := "no valid wordlist entries"
		if s.f.hostsFile != "" {
			reason = "no -hosts names under this target"
		}
		out.Error("%s for %s", reason, target)
		s.anyFailed = true
		s.status[i] = report.StatusFailed
		s.results[i] = targetResult{failed: true, err: reason}
		s.failedTargets++
		return p, false
	}
	// A resumed run re-emits these results; their records are needed only
	// when the output shows them, -diff compares them (#183), or a resume
	// follows them again (-follow-records, #432), or -ptr looks up their
	// addresses (#436).
	// A structured -o file needs them whatever stdout's format is (#501).
	s.cur.log = resultLog{full: s.format != output.FormatText || s.f.showRecords || s.diff != nil || s.f.followRecs || s.f.ptr ||
		slices.ContainsFunc(s.outputs, func(t outputTarget) bool { return t.format != output.FormatText })}
	s.entryDigests[i] = s.digest(entries)
	p.saved = s.resume.target(target)
	// Passive sources (-ct, -sources) propose names; each is still looked up
	// like a wordlist entry (#130, #193). One set of the entries serves
	// every source and the zone transfer (#248).
	// A target -exclude rules out is refused by the scan's preflight; it gets
	// no passive lookup and no zone transfer before that either (#372).
	p.inScope = !scan.TargetOutOfScope(s.in.excludes, target)
	// The lookup may have been fetched while the previous target scanned;
	// its lines were held, and print now, as if it had run here (#365).
	lookup := la.take(i)
	if lookup == nil {
		lookup = s.startLookup(ctx, target, p.saved, false)
	}
	lookup.wait()
	s.finishLookup(ctx, lookup, target, p.saved)
	// Only now is the next target's fetched: one lookup at a time.
	s.fetchAhead(la, i+1)
	p.sources, p.axfr = lookup.sources, lookup.axfr
	if s.f.namesFile != "" && p.inScope {
		// -names: the caller's own list joins as the first source, so its
		// names are tested like any source's and seed -permute (#589).
		p.sources = append([]targetSource{listSource(target, s.nameLines)}, p.sources...)
	}
	// Transferred and walked names are candidates like -ct's: each is still
	// looked up, so only names that resolve are reported (#85, #437). The
	// service names are looked up like wordlist entries (#419). Assemble
	// joins them in the order every front end uses, which a resumed scan
	// rebuilds (#472).
	plan := candidates.Plan{ServiceNames: s.f.srv && p.inScope}
	for _, src := range p.sources {
		plan.Sources = append(plan.Sources, candidates.Proposal{Source: src.Source, Names: src.Names})
	}
	if s.f.axfr && p.inScope {
		plan.Transfer = p.axfr.names
	}
	if s.f.nsecWalk && p.inScope {
		// What a resumed walk added comes last, so the positions the
		// interrupted run saved still name the same candidates (#482).
		plan.Walked, plan.WalkedLate = p.axfr.walked, p.axfr.walkedLate
	}
	cands, added := candidates.Assemble(target, entries, s.seeds, plan)
	s.cur.cands = cands
	lookup.sourceLines.replay(out.Info)
	for j, src := range p.sources {
		if src.Fetched {
			out.Info("%s", passive.AddedLine(sourceLabel(src.Source), len(src.Names), target, added.Sources[j]))
		}
	}
	lookup.axfrLines.replay(out.Info)
	if s.f.axfr && p.inScope && len(p.axfr.allowed) > 0 {
		out.Info("%s", passive.AddedLine("Zone transfer", len(p.axfr.names), target, added.Transfer))
	}
	if s.f.nsecWalk && p.inScope && len(p.axfr.walked)+len(p.axfr.walkedLate) > 0 {
		out.Info("%s", passive.AddedLine("NSEC walk", len(p.axfr.walked)+len(p.axfr.walkedLate), target, added.Walked+added.WalkedLate))
	}
	if plan.ServiceNames {
		out.Info("%s", passive.AddedLine("-srv", len(srvNames()), target, added.ServiceNames))
	}
	// -nsec3-collect: the candidates whose hash the zone's chain holds are
	// tested first, and their results name nsec3 among their sources; no
	// name is added or skipped (#477).
	var first []int
	if s.f.nsec3Collect && p.inScope && p.axfr.chain != nil {
		entries, extra := cands.Lists()
		var matched []string
		var checked int
		first, matched, checked = passes.NSEC3Matches(ctx, target, entries, extra, p.axfr.chain, scan.Excluder(s.in.excludes))
		cands.AddUnseeded(candidates.NSEC3, matched)
		p.axfr.matched = len(first)
		if all := len(entries) + len(extra); checked < all && ctx.Err() == nil {
			out.Info("%s", passes.NSEC3PartialNote(checked, all))
		}
		out.Info("%s", passes.NSEC3MatchedNote(len(first), target))
	}
	// The source names stay apart from the wordlist's entries, which every
	// -dL target shares: joining them would copy the whole list (#365).
	p.entries, p.extra = cands.Lists()
	p.seeds = cands.Seeds()
	p.pass = scanPass{domain: target, entries: p.entries, extra: p.extra, maxQueries: s.f.maxQueries, first: first}
	if s.deepWords != nil {
		// The name-length limit is the target's, as for -w; a label too
		// long under a deeper parent fails its lookup like any other.
		p.pass.deepEntries, _, _ = s.deepWords.For(target)
	}
	return p, true
}

// restoredTarget brings back what an interrupted run saved for target i
// (p.saved): its results are re-emitted, and the main pass in p is set to
// go on where the run stopped. finished reports that the saved run had
// finished the target, which is then recorded with no pass left to run.
func (s *session) restoredTarget(ctx context.Context, i int, p *targetPlan) (mainSaved *resumePass, restoredHits int, finished bool) {
	out, saved, target := s.out, p.saved, s.cur.target
	mainSaved, restoredHits = s.restoreTarget(saved)
	if saved.Done {
		out.Info("%s was finished before the run stopped; %d results restored", target, len(saved.Results))
		// The report keeps what the finished run found (#315).
		res := targetResult{done: true, final: mainSaved.Event(), sources: p.sources, axfr: p.axfr, foundBy: s.cur.foundBy, permuteOnly: s.f.permuteOnly}
		if s.f.permute {
			res.permutation = finishedPermutation(ctx, permuteInput{target: target, entries: p.entries, extra: p.extra, nsec3: p.axfr.chain, found: s.cur.log.mainPassNames(),
				seeds: p.seeds, words: s.permWords, prev: saved.Permute, restoredHits: restoredHits})
		}
		s.results[i] = res
		s.runs[i] = s.cur.log
		s.anyDone = true
		s.status[i] = report.StatusOK
		return mainSaved, restoredHits, true
	}
	switch {
	case s.f.permuteOnly:
		out.Info("Resuming the -permute-only pass for %s (%d results restored)", target, len(saved.Results))
	case saved.MainDone:
		out.Info("%s finished its main pass before the run stopped; %d results restored", target, len(saved.Results))
	default:
		p.pass.resumeFrom, p.pass.resumeNames = saved.RootDone, s.cur.log.mainPassNames()
		if s.f.followRecs {
			p.pass.resumeFollow = recordTargets(s.cur.log.results())
		}
		out.Info("Resuming %s at wordlist entry %d of %d (%d results restored)", target, saved.RootDone, len(p.entries)+len(p.extra), len(saved.Results))
	}
	return mainSaved, restoredHits, false
}

// restoreTarget re-emits what was found before the interrupt, so -o and the
// structured output hold the whole result set. It returns the main pass's
// saved state and the number of permutation results restored.
func (s *session) restoreTarget(saved *resumeTarget) (mainSaved *resumePass, restoredHits int) {
	ptrHits := 0 // -ptr results are not the main pass's either (#436)
	for _, r := range saved.Results {
		if ptrHit(r) {
			s.emitFrom(scan.Event{Result: r.Result}, false, candidates.FromPTR)
			ptrHits++
		} else {
			// r.Sources is what the stopped run reported: a -follow-records
			// hit is not in the candidate set, so recomputing its sources
			// would call it a wordlist hit (#441). nil recomputes, for state
			// written before results carried their sources.
			s.emitFrom(scan.Event{Result: r.Result}, r.Permutation, r.Sources)
		}
		s.cur.restored[r.Subdomain] = true
		if r.Permutation {
			restoredHits++
		}
	}
	mainSaved = &resumePass{RootDone: saved.RootDone, Stats: saved.Stats, Processed: saved.Processed, Total: saved.Total, Found: int64(len(saved.Results) - restoredHits - ptrHits),
		Pending: saved.Pending}
	return mainSaved, restoredHits
}

// mainPass scans a target's wordlist; saved is its state from an
// interrupted run, if any.
func (s *session) mainPass(ctx context.Context, p scanPass, saved *resumePass) targetResult {
	if saved != nil {
		left, ok := remainingBudget(s.f.maxQueries, saved.Processed)
		if !ok {
			s.out.Info("%s: the -max-queries budget of %d was spent before the run stopped", p.domain, s.f.maxQueries)
			return targetResult{done: true, final: saved.Event()}
		}
		p.maxQueries = left
		handOverPending(saved, &p, s.f.retryIncon)
	}
	res, refound := s.runPass(ctx, p, s.emitMain)
	if saved != nil && res.done {
		res.final = saved.Merge(checkpoint.WithoutRefound(res.final, refound))
	}
	return res
}

// targetRun is the state of the target being scanned: its results and
// where they came from. scanOneTarget starts a new one for each target.
type targetRun struct {
	target   string          // named in each result (#422)
	log      resultLog       // the target's results: -permute seeds, saved on interrupt
	cands    *candidates.Set // the target's candidates: what proposed each name (#273)
	foundBy  map[string]int  // the target's results per source (#273)
	restored map[string]bool // names re-emitted from a -resume state; nested -dL targets can both find a name, and each reports it (#408)
	refound  refoundCount    // restored names the running pass found again (#156, #408)
}

// runPass runs one pass of the current target and returns, with its result,
// the restored names it found again, which the caller takes out of the
// pass's counts before merging them with a saved run's (#156, #473).
func (s *session) runPass(ctx context.Context, p scanPass, emit func(scan.Event)) (targetResult, refoundCount) {
	s.cur.refound = refoundCount{}
	res := scanTarget(ctx, s, p, emit)
	return res, s.cur.refound
}

// recordTarget stores how target i ended and reports whether to go on to
// the next target.
func (s *session) recordTarget(i int, res targetResult) (next bool) {
	s.results[i] = res
	s.runs[i] = s.cur.log
	s.anyDone = s.anyDone || res.done
	s.anyFailed = s.anyFailed || res.failed
	s.status[i] = report.StatusOK
	switch {
	case res.failed:
		s.status[i] = report.StatusFailed
		s.failedTargets++
	case s.signalCode.Load() != 0:
		s.status[i] = report.StatusInterrupted
	}
	if res.resolverAbort && i < len(s.targets)-1 {
		s.out.Error("resolver %s looks overloaded; skipping the %d remaining targets (use -no-abort to continue)", dns.DisplayServer(s.f.dnsServer), len(s.targets)-1-i)
		for j := i + 1; j < len(s.targets); j++ {
			s.status[j] = report.StatusSkipped
			s.failedTargets++
		}
		return false
	}
	return true
}

// inconclusiveNames returns every finished pass's names whose lookup is
// still a timeout, refusal or failure, sorted and deduplicated (#217).
func (s *session) inconclusiveNames() []string {
	var names []string
	for _, res := range s.results {
		if res.done {
			names = append(names, res.final.Stats.Inconclusive...)
		}
		if p := res.permutation; p != nil && p.pass.done {
			names = append(names, p.pass.final.Stats.Inconclusive...)
		}
		if p := res.ptr; p != nil && p.pass.done {
			names = append(names, p.pass.final.Stats.Inconclusive...)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// stoppedEarly reports whether a pass ended with candidates left that a
// resume can still test: -max-duration ran out, or the reliability guard
// aborted it. Such a run ends without a signal, but is saved like an
// interrupted one (#294).
func (s *session) stoppedEarly() bool {
	for _, res := range s.results {
		if res.unfinished() || (res.permutation != nil && res.permutation.pass.unfinished()) || (res.ptr != nil && res.ptr.unfinished()) {
			return true
		}
	}
	return false
}

// listDigest is the digest of one wordlist, told by where its entries are
// held, not by reading them.
type listDigest struct {
	first *string
	n     int
	sum   string
}

// digest is checkpoint.EntryDigest(entries), computed once for a list held in the same
// place as the last one. Every -dL target usually gets the same slice of
// the wordlist, and hashing millions of entries again for each is a fixed
// cost per target (#544).
func (s *session) digest(entries []string) string {
	if len(entries) == 0 {
		return checkpoint.EntryDigest(entries)
	}
	if d := s.lastDigest; d.first == &entries[0] && d.n == len(entries) {
		return d.sum
	}
	s.lastDigest = listDigest{first: &entries[0], n: len(entries), sum: checkpoint.EntryDigest(entries)}
	return s.lastDigest.sum
}

// resumeInput names the flag whose input file is also the -o file at path,
// "" for none: -diff, -seeds or -hosts. A resumed run needs such a file as
// the stopped run read it.
func (s *session) resumeInput(path string) string {
	for _, in := range []struct{ flag, path string }{{"-diff", s.f.diff}, {"-seeds", s.f.seedsFile}, {"-hosts", s.f.hostsFile}} {
		if in.path != "" && in.path != "-" && output.SamePath(path, in.path) {
			return in.flag
		}
	}
	return ""
}

// finish saves or removes the resume state, writes the run-quality report
// and the -stats and -sarif files, closes the structured output and returns
// the exit code. The deferred -o file close in runWith runs after it.
func (s *session) finish(ctx context.Context) int {
	f, out := s.f, s.out
	logPoolHealth(s.in.pool, out)

	if s.signalCode.Load() != 0 || s.stoppedEarly() {
		// With -diff and -o on one file, the partial results must not replace
		// the baseline the resumed run compares against; the saved state holds
		// them, and the resumed run writes them to the -o file (#297). The
		// same goes for an -o file that is also the -seeds or -hosts file: the
		// resumed run checks that it has not changed (#513).
		if saveResumeState(s) {
			// The state this run resumed from now describes an earlier
			// position: left beside the new one, resuming it again would
			// repeat the work done since (#538).
			if s.resume != nil && !output.SamePath(s.resume.path, f.stateFile) {
				if err := os.Remove(s.resume.path); err == nil {
					out.Info("Removed %s, the state this run resumed from: %s replaces it", s.resume.path, f.stateFile)
				}
			}
			for _, rf := range s.files {
				switch flag := s.resumeInput(rf.path); flag {
				case "":
				case "-diff":
					s.keepBaseline = true
					out.Info("Leaving %s unchanged: it is the -diff baseline for the resumed run, which writes the full results", f.diff)
				default:
					s.keepBaseline = true
					out.Info("Leaving %s unchanged: it is the %s file of the resumed run, which writes the full results", rf.path, flag)
				}
			}
		}
	} else if s.resume != nil && !s.anyFailed {
		// The resumed run finished: its state file is spent (#109).
		if err := os.Remove(s.resume.path); err == nil {
			out.Info("Removed the finished run's resume state %s", s.resume.path)
		}
	}

	// The run-quality report (#70): the last jsonl line, and the -stats file.
	summary := buildSummary(s, time.Since(s.started))
	if s.diff != nil {
		summary.Diff = &output.DiffSummary{Previous: f.diff, Added: s.diff.added, Changed: s.diff.changed}
		sent := emitRemoved(ctx, s, &summary)
		summary.QueriesSent += sent
	}
	for _, rf := range s.files {
		rf.w.Summary(summary)
	}
	out.Summary(summary)
	if f.statsFile != "" {
		if err := output.WriteSummaryFile(f.statsFile, summary); err != nil {
			out.Error("writing -stats file: %v", err)
			s.fileErr = true
		}
	}
	if f.inconFile != "" && s.anyDone {
		if err := output.WriteNamesFile(f.inconFile, s.inconclusiveNames()); err != nil {
			out.Error("writing -inconclusive file: %v", err)
			s.fileErr = true
		}
	}
	if f.sarifFile != "" && s.anyDone {
		if err := output.WriteSARIF(f.sarifFile, resolveVersion(), s.takeovers, summary.Targets); err != nil {
			out.Error("writing -sarif file: %v", err)
			s.fileErr = true
		}
	}
	// Finalize structured output only if a scan finished, so an early error
	// (such as wildcard detection without -force) does not emit an empty
	// JSON array or a bare CSV header. -format json streams its array (#181):
	// results already written, such as ones restored by -resume before the
	// target failed, are closed into a valid document even when no scan
	// finished.
	started := out.Started() || slices.ContainsFunc(s.files, func(rf resultFile) bool { return rf.w.Started() })
	if s.anyDone || started {
		for i := range s.files {
			if err := s.files[i].w.Finish(); err != nil {
				out.Error("writing output file %s: %v", s.files[i].path, err)
				s.files[i].reported = true
				s.fileErr = true
			}
		}
		// stdout: a full disk or quota behind a redirect fails the run (#565).
		if err := out.Finish(); err != nil {
			out.Error("writing results to standard output: %v", err)
			s.fileErr = true
		}
		if f.testMode && !f.verbose {
			out.Info("NOTE: these results are SIMULATED; no DNS queries were sent (seed %d).", f.seed)
		}
	}
	ending := runEnding{
		signal: s.signalCode.Load(), fileErr: s.fileErr,
		targets: len(s.targets), failedTargets: s.failedTargets, anyFailed: s.anyFailed,
	}
	if s.diff != nil {
		ending.changes = s.diff.added + s.diff.removed + s.diff.changed
	}
	if held := s.failOn.held(summary); len(held) > 0 {
		ending.failOn = true
		out.Error("-fail-on: %s", strings.Join(held, "; "))
	}
	return ending.exitCode()
}

// printConfigNotes are what -print-config adds to a setting's source: where
// -dns-server system's address came from (#530).
func printConfigNotes(f cliFlags) map[string]string {
	switch {
	case f.systemDNSErr != nil:
		return map[string]string{"dns-server": "system resolver unavailable: " + f.systemDNSErr.Error()}
	case f.systemDNS:
		return map[string]string{"dns-server": "read from the system's configuration by -dns-server system"}
	}
	return nil
}
