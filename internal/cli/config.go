package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Defaults beyond the built-in ones come from a JSON config file and from
// SUBENUM_* environment variables (#88). Precedence, highest first:
// command-line flag > environment > config file > built-in default.

// configEnv overrides the config file location (also used by tests).
const configEnv = "SUBENUM_CONFIG"

// errConfig marks an invalid config file or environment value; run reports
// it as a usage error.
var errConfig = errors.New("invalid configuration")

// Setting sources, as -print-config reports them.
const (
	sourceDefault = "default"
	sourceConfig  = "config"
	sourceEnv     = "env"
	sourceFlag    = "flag"
)

// noDefaultFlags are never taken from the config file or environment: they
// select a mode or an action rather than a setting.
var noDefaultFlags = flagsWith(traitNoDefault)

// envOnlyRefused are the noDefaultFlags whose SUBENUM_* variable is an
// error rather than ignored: each changes what a run does.
var envOnlyRefused = flagsWith(traitEnvRefused)

// listFlags take comma-separated values, so the config file may also give
// them as a JSON array of strings.
var listFlags = flagsWith(traitList)

// repeatFlags may be given more than once on the command line (-w, -o). Like
// the listFlags, a config-file or SUBENUM_* string is a comma-separated list
// and the config file may give a JSON array; each array entry is one value,
// commas and all (#353).
var repeatFlags = flagsWith(traitRepeat)

// repeatValue is the Value of a repeatFlag: the values given, in order.
type repeatValue interface{ list() []string }

// sourceRank orders sources by precedence, highest last.
var sourceRank = map[string]int{sourceDefault: 0, sourceConfig: 1, sourceEnv: 2, sourceFlag: 3}

// splitRepeat splits a config-file or environment string for a repeatFlag
// into the values to Set, one per comma-separated entry.
func splitRepeat(name, v string) []string {
	if !repeatFlags[name] {
		return []string{v}
	}
	parts := strings.Split(v, ",")
	for i, p := range parts {
		parts[i] = strings.TrimSpace(p)
	}
	return parts
}

// configValues turns one config-file value into the flag values to Set: one
// value, or one per entry for a repeatFlag. Only strings, numbers and
// booleans are settings; fmt.Sprint of null or an object would silently
// become a bogus value such as "<nil>".
func configValues(name string, v any) ([]string, error) {
	list := listFlags[name] || repeatFlags[name]
	switch v := v.(type) {
	case string:
		return splitRepeat(name, v), nil
	case json.Number, bool:
		return []string{fmt.Sprint(v)}, nil
	case []any:
		if list {
			parts := make([]string, len(v))
			for i, p := range v {
				s, ok := p.(string)
				if !ok {
					return nil, fmt.Errorf("list entries must be strings")
				}
				parts[i] = s
			}
			if repeatFlags[name] {
				return parts, nil
			}
			return []string{strings.Join(parts, ",")}, nil
		}
	}
	if list {
		return nil, fmt.Errorf("must be a string or a list of strings")
	}
	return nil, fmt.Errorf("must be a string, number or boolean")
}

// defaultsLoader applies config-file and environment defaults to a FlagSet
// and remembers where each value came from.
type defaultsLoader struct {
	path    string              // config file; "" means none
	chosen  bool                // named by -config or $SUBENUM_CONFIG: it must exist (#531, #583)
	getenv  func(string) string // os.Getenv, or a fake in tests
	environ func() []string     // os.Environ; nil skips the unknown-name check
	sources map[string]string   // flag name -> source
	values  map[string]string   // flag name -> raw value applied
}

// newDefaultsLoader uses $SUBENUM_CONFIG, else <user config dir>/subenum/config.json.
// A file the variable names must exist, as one -config names must: a typo
// would otherwise drop its scope and pacing without a word (#583). Only the
// per-user file is optional.
func newDefaultsLoader() *defaultsLoader {
	if path := os.Getenv(configEnv); path != "" {
		return &defaultsLoader{path: path, chosen: true, getenv: os.Getenv, environ: os.Environ}
	}
	var path string
	if dir, err := os.UserConfigDir(); err == nil {
		path = filepath.Join(dir, "subenum", "config.json")
	}
	return &defaultsLoader{path: path, getenv: os.Getenv, environ: os.Environ}
}

// envName maps a flag to its environment variable: dns-server -> SUBENUM_DNS_SERVER.
func envName(flagName string) string {
	return "SUBENUM_" + strings.ToUpper(strings.ReplaceAll(flagName, "-", "_"))
}

// apply sets config-file, then environment values on fs without marking
// them as given on the command line, so explicit-only checks keep working.
// A bad value does not stop the others from being applied: every problem is
// returned, joined, so one run reports them all.
func (d *defaultsLoader) apply(fs *flag.FlagSet) error {
	d.sources = map[string]string{}
	d.values = map[string]string{}
	var errs []error
	// set applies values in order: one, or each entry of a repeatFlag list.
	set := func(name string, values []string, source string) bool {
		for _, value := range values {
			if err := fs.Lookup(name).Value.Set(value); err != nil {
				errs = append(errs, fmt.Errorf("%w: %s value %q for %s: %w", errConfig, source, value, name, err))
				return false
			}
		}
		if v, ok := fs.Lookup(name).Value.(interface{ markDefault() }); ok {
			v.markDefault()
		}
		d.values[name] = strings.Join(values, ",")
		return true
	}

	if d.path != "" {
		data, err := os.ReadFile(d.path)
		switch {
		case errors.Is(err, os.ErrNotExist) && !d.chosen:
		case err != nil:
			errs = append(errs, fmt.Errorf("%w: reading %s: %w", errConfig, d.path, err))
		default:
			var cfg map[string]any
			// Windows PowerShell 5.1's -Encoding utf8 and some editors
			// write a byte order mark, as the wordlist reader allows (#585).
			data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
			// UseNumber keeps 1000000 as "1000000", not float64's "1e+06".
			dec := json.NewDecoder(bytes.NewReader(data))
			dec.UseNumber()
			if err := dec.Decode(&cfg); err != nil {
				errs = append(errs, fmt.Errorf("%w: %s: %w", errConfig, d.path, err))
				break
			}
			// A decoder stops after one value: a second object, or text
			// after the closing brace, would be dropped without a word (#539).
			if _, err := dec.Token(); !errors.Is(err, io.EOF) {
				errs = append(errs, fmt.Errorf("%w: %s: unexpected data after the settings object", errConfig, d.path))
				break
			}
			// A map keeps the last of two equal keys, so a pasted or
			// merged file would drop the first value without a word (#600).
			for _, name := range duplicateKeys(data) {
				errs = append(errs, fmt.Errorf("%w: %s sets %q more than once", errConfig, d.path, name))
			}
			names := make([]string, 0, len(cfg))
			for name := range cfg {
				names = append(names, name)
			}
			sort.Strings(names)
			source := sourceConfig + " " + d.path
			for _, name := range names {
				switch {
				case noDefaultFlags[name]:
					errs = append(errs, fmt.Errorf("%w: %s sets %q, which is not allowed in a config file (give it on the command line)", errConfig, source, name))
					continue
				case fs.Lookup(name) == nil:
					errs = append(errs, fmt.Errorf("%w: %s sets unknown setting %q", errConfig, source, name))
					continue
				}
				values, err := configValues(name, cfg[name])
				if err != nil {
					errs = append(errs, fmt.Errorf("%w: %s value for %s %w", errConfig, source, name, err))
					continue
				}
				if set(name, values, source) {
					d.sources[name] = sourceConfig
				}
			}
		}
	}

	fs.VisitAll(func(fl *flag.Flag) {
		if noDefaultFlags[fl.Name] {
			// Ignoring SUBENUM_DRY_RUN would run the scan it was set to
			// prevent (#539). -version and -help are left alone: a workflow
			// may well have a SUBENUM_VERSION of its own.
			if envOnlyRefused[fl.Name] && d.getenv(envName(fl.Name)) != "" {
				errs = append(errs, fmt.Errorf("%w: %s is set, but -%s is command-line only; give it on the command line", errConfig, envName(fl.Name), fl.Name))
			}
			return
		}
		if v := d.getenv(envName(fl.Name)); v != "" && set(fl.Name, splitRepeat(fl.Name, v), envName(fl.Name)) {
			d.sources[fl.Name] = sourceEnv
		}
	})
	return errors.Join(errs...)
}

// duplicateKeys returns the keys the settings object in data gives more
// than once, sorted. data has already decoded as one object.
func duplicateKeys(data []byte) []string {
	dec := json.NewDecoder(bytes.NewReader(data))
	if _, err := dec.Token(); err != nil { // the opening {
		return nil
	}
	seen := map[string]bool{}
	var dups []string
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return dups
		}
		key, _ := tok.(string)
		if seen[key] && !slices.Contains(dups, key) {
			dups = append(dups, key)
		}
		seen[key] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return dups
		}
	}
	sort.Strings(dups)
	return dups
}

// otherEnv are SUBENUM_ variables that are not settings but are read
// elsewhere: the config file's path, and the live-network test switch.
// SUBENUM_VERSION is left alone, as apply leaves it (#539).
var otherEnv = map[string]bool{configEnv: true, "SUBENUM_VERSION": true, "SUBENUM_NETWORK_TESTS": true}

// unknownEnv describes each SUBENUM_ variable in the environment that names
// no setting, such as SUBENUM_DNSSERVER, with the setting it was probably
// meant to be (#600). They are not errors: a workflow may own SUBENUM_
// names of its own.
func (d *defaultsLoader) unknownEnv(fs *flag.FlagSet) []string {
	if d == nil || d.environ == nil {
		return nil
	}
	known := map[string]bool{}
	fs.VisitAll(func(fl *flag.Flag) { known[envName(fl.Name)] = true })
	var out []string
	for _, kv := range d.environ() {
		name, _, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(name, "SUBENUM_") || known[name] || otherEnv[name] {
			continue
		}
		msg := name + " names no setting and is ignored"
		if guess := closestEnv(name, known); guess != "" {
			msg += fmt.Sprintf(" (did you mean %s?)", guess)
		}
		out = append(out, msg)
	}
	sort.Strings(out)
	return out
}

// closestEnv returns the setting variable name is most likely a misspelling
// of, or "" if none is close: the same name without its underscores
// (SUBENUM_DNSSERVER), or one at most two edits away.
func closestEnv(name string, known map[string]bool) string {
	squash := func(s string) string { return strings.ReplaceAll(strings.TrimPrefix(s, "SUBENUM_"), "_", "") }
	best, bestDist := "", 3
	for k := range known {
		dist := editDistance(squash(name), squash(k))
		if dist < bestDist || (dist == bestDist && k < best) {
			best, bestDist = k, dist
		}
	}
	// A short name is a couple of edits from almost anything.
	if bestDist > 0 && len(squash(name)) < 5 {
		return ""
	}
	return best
}

// editDistance is the Levenshtein distance between a and b.
func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

// source reports where a flag's effective value came from: flag, env,
// config or default.
func (d *defaultsLoader) source(fs *flag.FlagSet, name string) string {
	if flagSet(fs, name) {
		return sourceFlag
	}
	if d != nil {
		if s, ok := d.sources[name]; ok {
			return s
		}
	}
	return sourceDefault
}

// describe names where a non-default setting came from, for error messages:
// "-r", "SUBENUM_R" or "r in the config file".
func (d *defaultsLoader) describe(fs *flag.FlagSet, name string) string {
	switch d.source(fs, name) {
	case sourceEnv:
		return envName(name)
	case sourceConfig:
		return fmt.Sprintf("%q in the config file", name)
	default:
		return "-" + name
	}
}

// printConfig writes every setting's effective value and its source.
func (d *defaultsLoader) printConfig(w io.Writer, fset *flag.FlagSet, notes map[string]string) {
	given := map[string]bool{}
	fset.Visit(func(fl *flag.Flag) { given[fl.Name] = true })
	if d.path != "" {
		_, _ = fmt.Fprintf(w, "# config file: %s\n", d.path)
	}
	fset.VisitAll(func(fl *flag.Flag) {
		if noDefaultFlags[fl.Name] {
			return
		}
		source := sourceDefault
		if s, ok := d.sources[fl.Name]; ok {
			source = s
		}
		if given[fl.Name] {
			source = sourceFlag
		}
		if rv, ok := fl.Value.(repeatValue); ok {
			// A JSON array, so ["a,b"] (one file) and ["a","b"] differ (#353).
			shown := append([]string{}, rv.list()...)
			for i, v := range shown {
				shown[i] = displaySetting(fl.Name, v)
			}
			list, _ := json.Marshal(shown)
			_, _ = fmt.Fprintf(w, "%-14s = %-24s (%s)\n", fl.Name, list, source)
			return
		}
		// A resolver shows as its scheme and host, as everywhere else: a
		// DoH path or query, or userinfo, can hold a credential.
		value := displaySetting(fl.Name, fl.Value.String())
		if fl.Name == "attempts" {
			value, source = d.effectiveAttempts(fset, value, source)
		}
		if n, ok := notes[fl.Name]; ok {
			source += "; " + n
		}
		_, _ = fmt.Fprintf(w, "%-14s = %-24q (%s)\n", fl.Name, value, source)
	})
}

// effectiveAttempts resolves -attempts, whose flag value 0 means "unset", to
// the value a scan uses, merging the deprecated -retries (#153).
func (d *defaultsLoader) effectiveAttempts(fset *flag.FlagSet, value, source string) (string, string) {
	attempts, aerr := strconv.Atoi(value)
	retries, rerr := strconv.Atoi(fset.Lookup("retries").Value.String())
	if aerr != nil || rerr != nil {
		return value, source
	}
	n, fromRetries, err := effectiveAttempts(attempts, retries, d.source(fset, "attempts"), d.source(fset, "retries"))
	if err != nil {
		return value, source
	}
	if fromRetries {
		source = d.source(fset, "retries") + ", from retries"
	}
	return strconv.Itoa(n), source
}

// settings returns the effective value of every setting that came from the
// environment or the config file, keyed by flag name, for the TUI's form.
func (d *defaultsLoader) settings(fs *flag.FlagSet) map[string]string {
	out := map[string]string{}
	for name, src := range d.sources {
		if src == sourceEnv || src == sourceConfig {
			out[name] = fs.Lookup(name).Value.String()
		}
	}
	return out
}

// configArg returns the file a -config (or --config) argument names, and
// whether one did. The arguments are read before the flags are parsed: the
// file's values are defaults the command line overrides, so they must be
// applied first (#531). As with any flag, the last -config wins (#557). A
// "--" ends the flags.
func configArg(args []string) (path string, found bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		name, value, hasValue := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-"), "=")
		if !strings.HasPrefix(a, "-") || name != "config" {
			continue
		}
		found = true
		switch {
		case hasValue:
			path = value
		case i+1 < len(args):
			i++
			path = args[i]
		default:
			path = ""
		}
	}
	return path, found
}
