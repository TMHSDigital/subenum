// Package passive names the keyless passive sources whose names seed a scan
// (#193): Certificate Transparency through crt.sh, the Wayback Machine's
// URL index, Certificate Transparency through SSLMate Cert Spotter
// (#416), and AlienVault OTX's passive DNS (#489). A source only proposes candidates; the scan still resolves each
// one, so a stale name costs a query, never a false result.
package passive

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/TMHSDigital/subenum/internal/ct"
	"github.com/TMHSDigital/subenum/internal/wordlist"
)

// Source finds names under a domain without querying the domain's DNS.
type Source interface {
	// Name is the source's short name, as -sources takes it.
	Name() string
	// Names returns names under domain relative to it ("api", "dev.api"),
	// sorted and deduplicated.
	Names(ctx context.Context, domain string) ([]string, error)
}

// Truncated is returned with the names a source did get when it stopped at
// one of its limits before reading everything (#272): the names are good,
// but some hosts may be missing. Callers use the names and report it.
type Truncated struct {
	Source string // the source's -sources name
	Why    string // the limit it hit
}

func (t *Truncated) Error() string {
	return fmt.Sprintf("%s results truncated: %s; some hosts may be missing", Labels[t.Source], t.Why)
}

// builtin is one built-in source: a new source is one row of builtins
// (#521).
type builtin struct {
	name  string // its -sources name
	label string // its name in messages
	new   func(Options) Source
}

// builtins are the sources -sources accepts, in the order they run.
var builtins = []builtin{
	{"ct", "Certificate Transparency", func(o Options) Source {
		return ctSource{ct.Client{BaseURL: o.BaseURLs["ct"], UserAgent: o.UserAgent}}
	}},
	{"wayback", "Wayback Machine", func(o Options) Source {
		return Wayback{BaseURL: o.BaseURLs["wayback"], UserAgent: o.UserAgent}
	}},
	{"certspotter", "Cert Spotter", func(o Options) Source {
		return CertSpotter{BaseURL: o.BaseURLs["certspotter"], UserAgent: o.UserAgent, APIKey: os.Getenv(CertSpotterKeyEnv)}
	}},
	{"otx", "AlienVault OTX", func(o Options) Source {
		return OTX{BaseURL: o.BaseURLs["otx"], UserAgent: o.UserAgent, APIKey: os.Getenv(OTXKeyEnv)}
	}},
}

// Known lists the sources -sources accepts, in the order they run.
var Known = func() []string {
	var names []string
	for _, b := range builtins {
		names = append(names, b.name)
	}
	return names
}()

// Labels are human-readable names for messages.
var Labels = func() map[string]string {
	labels := map[string]string{}
	for _, b := range builtins {
		labels[b.name] = b.label
	}
	return labels
}()

// Options configure the built-in sources.
type Options struct {
	// UserAgent identifies the client to each service.
	UserAgent string
	// BaseURLs replace a source's endpoint, by source name; tests point them
	// at local servers.
	BaseURLs map[string]string
}

// ParseList parses a comma-separated -sources value: known names only,
// lowercase, deduplicated, in Known order. Empty is no sources.
func ParseList(s string) ([]string, error) {
	want := map[string]bool{}
	for _, part := range strings.Split(s, ",") {
		name := strings.ToLower(strings.TrimSpace(part))
		if name == "" {
			continue
		}
		if !slices.Contains(Known, name) {
			return nil, fmt.Errorf("unknown source %q (want %s)", part, strings.Join(Known, ", "))
		}
		want[name] = true
	}
	var out []string
	for _, name := range Known {
		if want[name] {
			out = append(out, name)
		}
	}
	return out, nil
}

// New returns the built-in source called name.
func New(name string, opts Options) (Source, error) {
	for _, b := range builtins {
		if b.name == name {
			return b.new(opts), nil
		}
	}
	return nil, fmt.Errorf("unknown source %q", name)
}

// Merge returns the names that are neither among entries nor among extra
// (the names merged before), for the caller to put after both, so the
// entries' own order (and a resumed scan's positions) stays put. Names are
// relative to domain; wordlist.BuildRelative normalises them and drops
// invalid ones and ones too long for domain, and keeps one that ends in domain
// whole (#604). It looks the names up with one pass over
// each list and no map as large as them (#321), and writes to neither: the
// entries may be a wordlist every -dL target shares, which appending to
// would copy once per target (#365). The CLI and pkg/subenum share it, so
// both merge sources the same way (#265).
func Merge(entries, extra, names []string, domain string) (added []string) {
	built, _, _ := wordlist.BuildRelative(names, domain)
	return wordlist.NotIn(wordlist.NotIn(built, entries), extra)
}

// ctSource reports a crt.sh answer cut off at its read limit as Truncated,
// with the names read before the cut (#251).
type ctSource struct{ ct.Client }

func (s ctSource) Names(ctx context.Context, domain string) ([]string, error) {
	names, err := s.Client.Names(ctx, domain)
	if te, ok := errors.AsType[*ct.TruncatedError](err); ok {
		return names, &Truncated{Source: "ct", Why: te.Why}
	}
	return names, err
}
