package cli

import (
	"bytes"
	"context"
	"flag"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/retryhttp"
	"github.com/TMHSDigital/subenum/internal/scan"
	"github.com/TMHSDigital/subenum/internal/tui"
)

// TestMain keeps every test in this package hermetic: no developer config
// file or SUBENUM_* variable can change flag defaults (#88).
func TestMain(m *testing.M) {
	// Tests name repository files (examples/labs, docs, README.md) relative
	// to the module root, two levels up from this package.
	if err := os.Chdir(filepath.Join("..", "..")); err != nil {
		panic(err)
	}
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "SUBENUM_") {
			_ = os.Unsetenv(name)
		}
	}
	// An empty settings object stands in for the per-user file: a file
	// SUBENUM_CONFIG names must exist (#583).
	noConfig := filepath.Join(os.TempDir(), "subenum-test-empty-config.json")
	if err := os.WriteFile(noConfig, []byte("{}"), 0o600); err != nil {
		panic(err)
	}
	_ = os.Setenv(configEnv, noConfig)
	// An interrupted run saves resume state; keep it out of the package dir.
	_ = os.Setenv("SUBENUM_STATE", filepath.Join(os.TempDir(), "subenum-test-resume.json"))
	// Passive-source tests use failing local servers; retry them at once.
	retryhttp.Sleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	os.Exit(m.Run())
}

// TestDefaultsPrecedence covers #88: flag > environment > config file >
// built-in default, for each kind of flag.
func TestDefaultsPrecedence(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, []byte(`{"dns-server": "1.1.1.1:53", "rate": 1000000, "t": 10, "force": true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"SUBENUM_RATE": "300", "SUBENUM_T": "20"}
	d := &defaultsLoader{path: cfg, getenv: func(k string) string { return env[k] }}

	f, _, fs, err := parseFlagsWith([]string{"-t", "30", "example.com"}, d.apply, nil)
	if err != nil {
		t.Fatal(err)
	}
	if f.dnsServer != "1.1.1.1:53" || !f.force {
		t.Errorf("config not applied: dns-server %q, force %v", f.dnsServer, f.force)
	}
	if f.rate != 300 {
		t.Errorf("rate = %d, want 300 (env beats config)", f.rate)
	}
	if f.concurrency != 30 {
		t.Errorf("t = %d, want 30 (flag beats env and config)", f.concurrency)
	}
	if f.timeoutMs != 1000 {
		t.Errorf("timeout = %d, want the built-in 1000", f.timeoutMs)
	}

	var out bytes.Buffer
	d.printConfig(&out, fs, nil)
	for _, want := range []string{`dns-server     = "1.1.1.1:53"`, "(config)", `rate           = "300"`, "(env)", `t              = "30"`, "(flag)", `timeout        = "1000"`, "(default)",
		`attempts       = "1"`} { // the effective value, not the flag's unset 0 (#153)
		if !strings.Contains(out.String(), want) {
			t.Errorf("-print-config lacks %q:\n%s", want, out.String())
		}
	}

	// A config value no longer counts as "given on the command line", so
	// explicit-only checks (such as -progress on a non-terminal) still work.
	given := false
	fs.Visit(func(fl *flag.Flag) { given = given || fl.Name == "dns-server" })
	if given {
		t.Error("a config-file value was marked as an explicit flag")
	}
}

// TestRepeatFlagDefaults covers #353: the config file sets several -w or -o
// values as a JSON array (one value per entry, commas kept), a config or
// SUBENUM_* string is a comma-separated list, and -print-config shows them as
// a JSON array. -sources takes an array like -exclude and -type.
func TestRepeatFlagDefaults(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, []byte(`{"o": ["a.txt", "jsonl:b,c.jsonl"], "w": ["x.txt", "y.txt"], "sources": ["ct", "wayback"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		env       map[string]string
		wantW     []string
		wantO     []string
		printWant []string
	}{
		{"config arrays", nil, []string{"x.txt", "y.txt"}, []string{"a.txt", "jsonl:b,c.jsonl"},
			[]string{`w              = ["x.txt","y.txt"]`, `o              = ["a.txt","jsonl:b,c.jsonl"]`, `sources        = "ct,wayback"`}},
		{"env lists replace config", map[string]string{"SUBENUM_W": "w1.txt, w2.txt", "SUBENUM_O": "out.txt,jsonl:out.jsonl"},
			[]string{"w1.txt", "w2.txt"}, []string{"out.txt", "jsonl:out.jsonl"},
			[]string{`w              = ["w1.txt","w2.txt"]`, `o              = ["out.txt","jsonl:out.jsonl"] (env)`}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := &defaultsLoader{path: cfg, getenv: func(k string) string { return tc.env[k] }}
			f, _, fs, err := parseFlagsWith([]string{"example.com"}, d.apply, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(f.wordlists.paths, tc.wantW) || !slices.Equal(f.outputs.specs, tc.wantO) || f.sources != "ct,wayback" {
				t.Errorf("w %q, o %q, sources %q; want %q, %q, ct,wayback", f.wordlists.paths, f.outputs.specs, f.sources, tc.wantW, tc.wantO)
			}
			var out bytes.Buffer
			d.printConfig(&out, fs, nil)
			for _, want := range tc.printWant {
				if !strings.Contains(out.String(), want) {
					t.Errorf("-print-config lacks %q:\n%s", want, out.String())
				}
			}
		})
	}

	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"w": ["x.txt", 1]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	d := &defaultsLoader{path: bad, getenv: func(string) string { return "" }}
	if _, _, _, err := parseFlagsWith(nil, d.apply, nil); err == nil || !strings.Contains(err.Error(), "list entries must be strings") {
		t.Errorf("non-string -w entry: err = %v", err)
	}
}

func TestDefaultsErrors(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"unknown key": `{"no-such-flag": 1}`,
		"bad value":   `{"t": "many"}`,
		"mode flag":   `{"tui": true}`,
		"not json":    `dns-server = "1.1.1.1"`,
		// #539: what follows the first value was dropped without a word.
		"two objects":   `{"rate": 20} {"t": 50}`,
		"trailing text": `{"rate": 20} rate=30`,
	} {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		d := &defaultsLoader{path: path, getenv: func(string) string { return "" }}
		if _, _, _, err := parseFlagsWith(nil, d.apply, nil); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	d := &defaultsLoader{getenv: func(k string) string {
		if k == "SUBENUM_RATE" {
			return "fast"
		}
		return ""
	}}
	if _, _, _, err := parseFlagsWith(nil, d.apply, nil); err == nil || !strings.Contains(err.Error(), "SUBENUM_RATE") {
		t.Errorf("bad env value: err = %v", err)
	}
	// #539: a mode flag's variable is refused, not ignored; a variable named
	// like -version, which a workflow may use for itself, is left alone.
	for _, name := range []string{"SUBENUM_DRY_RUN", "SUBENUM_TUI", "SUBENUM_RESUME", "SUBENUM_PRINT_CONFIG"} {
		d := &defaultsLoader{getenv: func(k string) string {
			if k == name {
				return "true"
			}
			return ""
		}}
		if _, _, _, err := parseFlagsWith(nil, d.apply, nil); err == nil || !strings.Contains(err.Error(), name+" is set") {
			t.Errorf("%s: err = %v, want it refused", name, err)
		}
	}
	d = &defaultsLoader{getenv: func(k string) string {
		if k == "SUBENUM_VERSION" {
			return "0.14.0"
		}
		return ""
	}}
	if _, _, _, err := parseFlagsWith(nil, d.apply, nil); err != nil {
		t.Errorf("SUBENUM_VERSION set: err = %v, want it ignored", err)
	}
}

func TestE2EConfigErrorExits2(t *testing.T) {
	cfg := writeFile(t, "config.json", `{"no-such-flag": true}`)
	t.Setenv(configEnv, cfg)
	if code, out := runCLIMerged(t, "-simulate", "example.com"); code != 2 || !strings.Contains(out, "no-such-flag") {
		t.Fatalf("exit %d, output %q", code, out)
	}
}

// TestGeneratedDocsCoverEveryFlag covers #88: each completion script and the
// man page mention every flag.
func TestGeneratedDocsCoverEveryFlag(t *testing.T) {
	outputs := map[string]string{}
	for shell := range completionFiles {
		var b bytes.Buffer
		if err := writeCompletion(&b, shell); err != nil {
			t.Fatal(err)
		}
		outputs[shell] = b.String()
	}
	var man bytes.Buffer
	writeManPage(&man)
	outputs["man"] = man.String()

	for _, f := range flagInfos() {
		for kind, text := range outputs {
			want := "-" + f.name
			switch kind {
			case "fish":
				want = "-o " + f.name
			case "man":
				want = `\-` + strings.ReplaceAll(f.name, "-", `\-`)
			}
			if !strings.Contains(text, want) {
				t.Errorf("%s output does not mention flag %s", kind, f.name)
			}
		}
	}
	if code, _ := runSubcommand([]string{"completion", "tcsh"}, &bytes.Buffer{}, &bytes.Buffer{}); code != exitUsage {
		t.Errorf("unknown shell: exit %d, want 2", code)
	}
}

// TestRunSubcommand covers #174: argument checks for each subcommand, a
// non-subcommand falling through to a scan, and generate-assets writing every
// file, or failing with exit 1 when the directory cannot be created. Runs on
// every OS, unlike the release-build step in CI.
func TestRunSubcommand(t *testing.T) {
	for _, args := range [][]string{nil, {"example.com"}, {"-simulate"}, {"frobnicate", "x"}} {
		if code, ok := runSubcommand(args, &bytes.Buffer{}, &bytes.Buffer{}); ok || code != 0 {
			t.Errorf("%q: (%d, %v), want (0, false)", args, code, ok)
		}
	}
	for _, args := range [][]string{{"completion"}, {"completion", "bash", "zsh"}, {"generate-assets"}, {"generate-assets", "a", "b"}} {
		var stdout, stderr bytes.Buffer
		code, ok := runSubcommand(args, &stdout, &stderr)
		if !ok || code != exitUsage || !strings.Contains(stderr.String(), "Usage: subenum "+args[0]) || stdout.Len() != 0 {
			t.Errorf("%q: (%d, %v), stderr %q, stdout %q; want a usage error", args, code, ok, stderr.String(), stdout.String())
		}
	}
	var man bytes.Buffer
	if code, ok := runSubcommand([]string{"man"}, &man, &bytes.Buffer{}); !ok || code != exitOK || !strings.HasPrefix(man.String(), ".TH") {
		t.Errorf("man: (%d, %v), output starts %.20q", code, ok, man.String())
	}

	dir := t.TempDir()
	if code, ok := runSubcommand([]string{"generate-assets", dir}, &bytes.Buffer{}, &bytes.Buffer{}); !ok || code != exitOK {
		t.Fatalf("generate-assets: (%d, %v), want (0, true)", code, ok)
	}
	want := []string{filepath.Join("man", "subenum.1")}
	for _, name := range completionFiles {
		want = append(want, filepath.Join("completions", name))
	}
	for _, rel := range want {
		if fi, err := os.Stat(filepath.Join(dir, rel)); err != nil || fi.Size() == 0 {
			t.Errorf("generate-assets did not write %s: %v", rel, err)
		}
	}

	// A regular file where the directory should go cannot be created on any
	// OS, even as root, unlike a permission-based read-only directory.
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	code, ok := runSubcommand([]string{"generate-assets", filepath.Join(blocker, "out")}, &bytes.Buffer{}, &stderr)
	if !ok || code != exitFailure || !strings.Contains(stderr.String(), "Error:") {
		t.Errorf("unwritable dir: (%d, %v), stderr %q; want exit 1 with an error", code, ok, stderr.String())
	}
}

// TestDefaultsValueTypes covers #116: only scalars are settings, list flags
// also take a JSON array, and mode flags are refused by name.
func TestDefaultsValueTypes(t *testing.T) {
	dir := t.TempDir()
	load := func(content string) (cliFlags, error) {
		path := filepath.Join(dir, "config.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		d := &defaultsLoader{path: path, getenv: func(string) string { return "" }}
		f, _, _, err := parseFlagsWith(nil, d.apply, nil)
		return f, err
	}
	for _, bad := range []string{`{"format": null}`, `{"t": {"n": 1}}`, `{"t": [1]}`, `{"exclude": [1]}`} {
		if _, err := load(bad); err == nil || !strings.Contains(err.Error(), "must be") {
			t.Errorf("%s: err = %v, want a type error", bad, err)
		}
	}
	for _, mode := range []string{`{"resume": "state.json"}`, `{"tui": true}`} {
		if _, err := load(mode); err == nil || !strings.Contains(err.Error(), "not allowed") {
			t.Errorf("%s: err = %v, want \"not allowed\"", mode, err)
		}
	}
	f, err := load(`{"exclude": ["a.example.com", "*.b.example.com"], "type": ["A", "CNAME"], "dns-server": ["1.1.1.1:53", "9.9.9.9:53"]}`)
	if err != nil || f.exclude != "a.example.com,*.b.example.com" || f.recordTypes != "A,CNAME" || f.dnsServer != "1.1.1.1:53,9.9.9.9:53" {
		t.Errorf("list values: exclude %q, type %q, dns-server %q, err %v", f.exclude, f.recordTypes, f.dnsServer, err)
	}
	// Every bad value is reported, not just the first.
	if _, err := load(`{"t": "many", "rate": "fast"}`); err == nil || !strings.Contains(err.Error(), "many") || !strings.Contains(err.Error(), "fast") {
		t.Errorf("two bad values: err = %v", err)
	}
}

// TestE2EBrokenConfigStillAnswersHelp covers #116: -h, -version and
// -print-config work with a bad SUBENUM_* value; a scan still refuses.
func TestE2EBrokenConfigStillAnswersHelp(t *testing.T) {
	t.Setenv("SUBENUM_T", "abc")
	for _, args := range [][]string{{"-h"}, {"-version"}, {"-print-config"}} {
		if code, out := runCLIMerged(t, args...); code != exitOK {
			t.Errorf("%v: exit %d, want 0\n%s", args, code, out)
		}
	}
	if code, out := runCLIMerged(t, "-simulate", "example.com"); code != exitUsage || !strings.Contains(out, "SUBENUM_T") {
		t.Errorf("scan with a bad env value: exit %d\n%s", code, out)
	}
}

// TestE2EAttemptsPrecedence covers #116: an explicit flag beats a config or
// env value of the other spelling instead of conflicting with it.
func TestE2EAttemptsPrecedence(t *testing.T) {
	wl := writeFile(t, "wl.txt", "www\n")
	t.Setenv(configEnv, writeFile(t, "config.json", `{"attempts": 3}`))
	if code, out := runCLIMerged(t, "-simulate", "-retries", "2", "-w", wl, "example.com"); code != exitOK {
		t.Errorf("config attempts + -retries: exit %d\n%s", code, out)
	}
	t.Setenv("SUBENUM_RETRIES", "2")
	if code, out := runCLIMerged(t, "-simulate", "-attempts", "2", "-w", wl, "example.com"); code != exitOK {
		t.Errorf("SUBENUM_RETRIES + -attempts: exit %d\n%s", code, out)
	}
}

// TestFileFlagsAreComplete covers #117: every flag that takes a path is in
// fileFlags, so shells complete file names for it. A new flag whose usage
// mentions a file fails here until it is added.
func TestFileFlagsAreComplete(t *testing.T) {
	for _, f := range flagInfos() {
		if strings.Contains(strings.ToLower(f.usage), "file") && !f.isBool && !fileFlags[f.name] {
			t.Errorf("-%s takes a path (%q) but is not in fileFlags", f.name, f.usage)
		}
	}
	for name := range fileFlags {
		if !slices.ContainsFunc(flagInfos(), func(f flagInfo) bool { return f.name == name }) {
			t.Errorf("fileFlags lists -%s, which is not a flag", name)
		}
	}
}

// TestFlagTraitMapsNameRealFlags covers #402: every name-keyed table of
// flag behaviour names a registered flag, so a renamed or misspelled flag
// fails here instead of silently doing nothing.
func TestFlagTraitMapsNameRealFlags(t *testing.T) {
	registered := map[string]bool{}
	for _, f := range flagInfos() {
		registered[f.name] = true
	}
	// The flag package answers -h and -help itself; they are never registered.
	builtin := map[string]bool{"h": true, "help": true}
	for table, names := range map[string][]string{
		"noDefaultFlags":  slices.Collect(maps.Keys(noDefaultFlags)),
		"listFlags":       slices.Collect(maps.Keys(listFlags)),
		"repeatFlags":     slices.Collect(maps.Keys(repeatFlags)),
		"unsavedSettings": slices.Collect(maps.Keys(unsavedSettings)),
		"pacingFlags":     slices.Collect(maps.Keys(pacingFlags)),
		"valueChoices":    slices.Collect(maps.Keys(valueChoices)),
	} {
		for _, name := range names {
			if !registered[name] && !builtin[name] {
				t.Errorf("%s lists -%s, which is not a flag", table, name)
			}
		}
	}
}

// -print-config shows the attempts value a scan will use, not the raw 0
// sentinel (#153).
func TestPrintConfigEffectiveAttempts(t *testing.T) {
	for _, tc := range []struct {
		args []string
		env  map[string]string
		want string
	}{
		{nil, nil, `attempts       = "1"                      (default)`},
		{[]string{"-attempts", "4"}, nil, `attempts       = "4"                      (flag)`},
		{[]string{"-retries", "3"}, nil, `attempts       = "3"                      (flag, from retries)`},
		{nil, map[string]string{"SUBENUM_RETRIES": "2"}, `attempts       = "2"                      (env, from retries)`},
		{[]string{"-attempts", "5"}, map[string]string{"SUBENUM_RETRIES": "2"}, `attempts       = "5"                      (flag)`},
	} {
		d := &defaultsLoader{getenv: func(k string) string { return tc.env[k] }}
		_, _, fs, err := parseFlagsWith(append(tc.args, "example.com"), d.apply, nil)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		d.printConfig(&out, fs, nil)
		if !strings.Contains(out.String(), tc.want) {
			t.Errorf("%v %v: -print-config lacks %q:\n%s", tc.args, tc.env, tc.want, out.String())
		}
	}
}

// -print-config shows a tls:// or https:// resolver, from a flag, the
// environment or an inline -r list, as its scheme and host only, as reports
// and logs do: the path, query and user name stay out of the output.
func TestPrintConfigShowsResolverHostOnly(t *testing.T) {
	const doh = "https://user:pw@doh.example/dns-query/abc123?key=xyz789"
	for _, tc := range []struct {
		args []string
		env  map[string]string
		want string
	}{
		{[]string{"-dns-server", doh}, nil, `dns-server     = "https://doh.example/…"`},
		{nil, map[string]string{"SUBENUM_DNS_SERVER": doh}, `dns-server     = "https://doh.example/…"`},
		{[]string{"-r", "192.0.2.1," + doh + ",tls://dot.example:853/p"}, nil, `r              = "192.0.2.1,https://doh.example/…,tls://dot.example:853/…"`},
	} {
		d := &defaultsLoader{getenv: func(k string) string { return tc.env[k] }}
		_, _, fs, err := parseFlagsWith(append(tc.args, "example.com"), d.apply, nil)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		d.printConfig(&out, fs, nil)
		got := out.String()
		if !strings.Contains(got, tc.want) {
			t.Errorf("%v %v: -print-config lacks %q:\n%s", tc.args, tc.env, tc.want, got)
		}
		for _, part := range []string{"abc123", "xyz789", "user:pw", "/p\""} {
			if strings.Contains(got, part) {
				t.Errorf("%v %v: -print-config shows %q of the resolver URL:\n%s", tc.args, tc.env, part, got)
			}
		}
	}
}

// tuiOmittedFlags are flags the TUI form deliberately has no field for: they
// control CLI-only output, input sources, run state or modes the form does not
// offer, so a command-line, SUBENUM_* or config file value for them never
// seeds the form (-tui warns about one given on the command line). A built-in
// -simulate-zone fills the Lab Scenario field and a scenario file is refused
// before the form opens (#528); -ct becomes ct in Sources (#348), and
// -exclude-file is read into Exclude (#418).
var tuiOmittedFlags = map[string]bool{
	"tui": true, "print-config": true, "dry-run": true, "version": true, "v": true, "progress": true, "silent": true,
	"retries": true, "nsec3-collect": true, "config": true, "show-records": true,
	"sarif": true, "exclude-file": true, "ct": true, "seeds": true, "state": true,
	"diff": true, "diff-records": true, "fail-on": true, "dL": true, "seed": true, "resume": true, "log-format": true,
	"inconclusive": true, "takeover-providers": true, "takeover-providers-only": true,
	"recursive-w":  true,
	"permute-only": true, "permute-w": true,
}

// TestSettingNamesAgreeAcrossFrontEnds covers #160: every flag is either wired
// into the TUI form or listed in tuiOmittedFlags, every flag the form reads
// exists, and every engine setting names a real flag. Adding a flag, a form
// field or a setting in one place but not the others fails here.
func TestSettingNamesAgreeAcrossFrontEnds(t *testing.T) {
	_, _, fs, _ := parseFlags(nil)
	wired := map[string]bool{}
	for _, name := range tui.Flags() {
		if wired[name] {
			t.Errorf("TUI reads -%s for two fields", name)
		}
		wired[name] = true
		if fs.Lookup(name) == nil {
			t.Errorf("TUI reads -%s, which is not a flag", name)
		}
		if tuiOmittedFlags[name] {
			t.Errorf("-%s is wired into the TUI and also listed in tuiOmittedFlags", name)
		}
	}
	fs.VisitAll(func(fl *flag.Flag) {
		if !wired[fl.Name] && !tuiOmittedFlags[fl.Name] {
			t.Errorf("-%s is neither wired into the TUI form nor listed in tuiOmittedFlags", fl.Name)
		}
	})
	for name := range tuiOmittedFlags {
		if fs.Lookup(name) == nil {
			t.Errorf("tuiOmittedFlags lists -%s, which is not a flag", name)
		}
	}
	for _, s := range scan.Settings {
		if fs.Lookup(s.Names().Flag) == nil {
			t.Errorf("setting %q names flag %q, which is not a flag", s, s.Names().Flag)
		}
	}
}

// TestTypedFlagBeatsConflictingDefault covers #600: a config-file or
// SUBENUM_* default that conflicts with a flag typed on the command line is
// dropped for the run, with a note naming it, instead of refusing the run.
func TestTypedFlagBeatsConflictingDefault(t *testing.T) {
	words := writeFile(t, "words.txt", "www\n")
	hosts := writeFile(t, "hosts.txt", "www.lab.example\n")
	domains := writeFile(t, "d.txt", "lab.example\n")
	for _, tc := range []struct {
		name, cfg string
		args      []string
		dropped   string
	}{
		{"config hosts, typed -w", `{"hosts": "` + filepath.ToSlash(hosts) + `"}`, []string{"-w", words}, `"hosts" in the config file`},
		{"config dL, typed domain", `{"dL": "` + filepath.ToSlash(domains) + `"}`, []string{"-w", words}, `"dL" in the config file`},
		{"config recursive, typed -hosts", `{"recursive": true}`, []string{"-hosts", hosts}, `"recursive" in the config file`},
		{"config no-wordlist, typed -w", `{"no-wordlist": true, "srv": true, "type": "A,SRV"}`, []string{"-w", words}, `"no-wordlist" in the config file`},
		{"config no-wordlist, typed -hosts", `{"no-wordlist": true, "srv": true, "type": "A,SRV"}`, []string{"-hosts", hosts}, `"no-wordlist" in the config file`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := writeFile(t, "config.json", tc.cfg)
			args := append([]string{"-config", cfg}, tc.args...)
			code, out := runCLIMerged(t, append(args, "-simulate", "-hit-rate", "100", "-seed", "1", "lab.example")...)
			if code != exitOK || !strings.Contains(out, "Note: "+tc.dropped+" is ignored for this run") || !strings.Contains(out, "www.lab.example") {
				t.Errorf("exit %d, want the run to go ahead without %s\n%s", code, tc.dropped, out)
			}
		})
	}
	// Two values at the same level still conflict.
	cfg := writeFile(t, "both.json", `{"recursive": true, "hosts": "`+filepath.ToSlash(hosts)+`"}`)
	if code, out := runCLIMerged(t, "-config", cfg, "-simulate", "lab.example"); code != exitUsage || !strings.Contains(out, "-recursive cannot be used with -hosts") {
		t.Errorf("recursive and hosts both in the config file: exit %d, want a usage error\n%s", code, out)
	}
}

// TestConfigDuplicateKeysAndUnknownEnv covers #600: a config file that gives
// a setting twice is an error instead of keeping the last value, and
// -print-config and -v name a SUBENUM_ variable that matches no setting.
func TestConfigDuplicateKeysAndUnknownEnv(t *testing.T) {
	cfg := writeFile(t, "dup.json", `{"rate": 10, "t": 500, "rate": 5000, "rate": 7}`)
	if code, out := runCLIMerged(t, "-config", cfg, "-simulate", "example.com"); code != exitUsage || !strings.Contains(out, `sets "rate" more than once`) || strings.Count(out, "more than once") != 1 {
		t.Errorf("duplicate key: exit %d, want one usage error naming rate\n%s", code, out)
	}
	if got := duplicateKeys([]byte(`{"a": {"a": 1, "a": 2}, "b": [1, 2], "c": 3}`)); len(got) != 0 {
		t.Errorf("nested keys counted as duplicates: %v", got)
	}

	t.Setenv("SUBENUM_DNSSERVER", "10.0.0.53")
	t.Setenv("SUBENUM_RATE", "20")
	d := &defaultsLoader{getenv: func(string) string { return "" }, environ: func() []string {
		return []string{"SUBENUM_DNSSERVER=10.0.0.53", "SUBENUM_RATE=20", "SUBENUM_RATELIMIT=20", "SUBENUM_MY_OWN_THING=1", "SUBENUM_CONFIG=x", "SUBENUM_VERSION=1", "PATH=/bin"}
	}}
	_, _, fs, _ := parseFlags(nil)
	want := []string{
		"SUBENUM_DNSSERVER names no setting and is ignored (did you mean SUBENUM_DNS_SERVER?)",
		"SUBENUM_MY_OWN_THING names no setting and is ignored",
		"SUBENUM_RATELIMIT names no setting and is ignored",
	}
	if got := d.unknownEnv(fs); !slices.Equal(got, want) {
		t.Errorf("unknownEnv:\n got %q\nwant %q", got, want)
	}
	if _, out := runCLIMerged(t, "-print-config"); !strings.Contains(out, "Note: SUBENUM_DNSSERVER names no setting") || strings.Contains(out, "Note: SUBENUM_RATE ") {
		t.Errorf("-print-config did not name the misspelled variable:\n%s", out)
	}
}
