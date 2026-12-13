package subenum

import (
	"context"
	"fmt"
	"slices"

	"github.com/TMHSDigital/subenum/internal/candidates"
	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/passive"
	"github.com/TMHSDigital/subenum/internal/wordlist"
)

// Source proposes names under a domain for Config.Sources (#193). The
// passive sources below do not query the domain's DNS; ZoneTransfer asks
// its name servers. Implement it to seed scans from your own inventory or
// another passive index.
type Source interface {
	// Names returns names under domain, relative to it ("api", "dev.api").
	// Names that are not valid in DNS are dropped by the scan.
	Names(ctx context.Context, domain string) ([]string, error)
}

var sourceUserAgent = passive.UserAgent("subenum-library")

// CertificateTransparency returns the source behind the CLI's -ct: names in
// Certificate Transparency logs, through crt.sh. One HTTPS request per scan,
// no API key.
func CertificateTransparency() Source {
	return builtinSource("ct")
}

// WaybackMachine returns the source behind the CLI's -sources wayback:
// hostnames in the Wayback Machine's index of archived URLs. One HTTPS
// request per scan, no API key.
func WaybackMachine() Source {
	return builtinSource("wayback")
}

// CertSpotter returns the source behind the CLI's -sources certspotter:
// names in Certificate Transparency logs through SSLMate Cert Spotter, a
// second CT index for when crt.sh is down (#416). No API key is needed; one
// in CERTSPOTTER_API_KEY raises the small unauthenticated hourly quota. It
// reads up to 10 pages, one HTTPS request each, per scan.
func CertSpotter() Source {
	return builtinSource("certspotter")
}

// OTX returns the source behind the CLI's -sources otx: host names in
// AlienVault OTX's passive DNS, which can hold names no certificate lists
// (#489). One HTTPS request per scan. A key in OTX_API_KEY is sent when
// set; without one OTX may refuse the lookup, which is the source failing.
func OTX() Source {
	return builtinSource("otx")
}

// NamesSource returns the source behind the CLI's -names (#589): names the
// caller already holds, such as another tool's output, tested alongside
// Words. names are full host names; a scan tests those under Config.Domain
// (an IDN in its punycode form) and drops the rest and any invalid one. Its
// results name "names" among their Sources, and its names seed the permute
// pass like any source's. It sends nothing anywhere; names is copied.
func NamesSource(names []string) Source {
	return listSource(slices.Clone(names))
}

type listSource []string

// Name labels the source in Result.Sources as the CLI does.
func (listSource) Name() string { return candidates.Names }

// Names returns the names under domain, relative to it.
func (l listSource) Names(_ context.Context, domain string) ([]string, error) {
	return wordlist.NamesUnder(domain, l), nil
}

// builtinSource builds a source from the same registry as the CLI's
// -sources (#265).
func builtinSource(name string) Source {
	src, err := passive.New(name, passive.Options{UserAgent: sourceUserAgent})
	if err != nil { // name is one of passive.Known
		panic(err)
	}
	return src
}

// sourceLabel names sources[i] in Result.Sources (#273).
func sourceLabel(src Source, i int) string {
	if n, ok := src.(interface{ Name() string }); ok && n.Name() != "" {
		return n.Name()
	}
	return fmt.Sprintf("Sources[%d]", i)
}

// sourceNames asks every source for domain's names at once (#271) and
// returns what each gave, in the order of sources, for the candidate set
// the command line builds too, which knows who proposed each name (#273).
// A failed source is reported as a NoticeSource event, and named in failed
// for Stats.SourcesFailed (#563). ZoneTransfer skips the name servers
// excluded rules out of scope (#372), and NSECWalk the names too (#437).
// chain is the first NSEC3 chain an NSEC3Collect gathered (#608); nil for
// none.
func sourceNames(ctx context.Context, out chan<- Event, sources []Source, domain string, excluded func(string) bool) (proposals []candidates.Proposal, failed []string, chain *dns.NSEC3Chain) {
	chains := make([]*dns.NSEC3Chain, len(sources))
	// The command line's fan-out (#355), over the caller's sources.
	answers := passive.Gather(len(sources), func(i int) ([]string, error) {
		if sources[i] == nil {
			return nil, nil
		}
		if z, ok := sources[i].(zoneSource); ok {
			return z.names(ctx, domain, excluded)
		}
		if w, ok := sources[i].(walkSource); ok {
			return w.names(ctx, domain, excluded)
		}
		if c, ok := sources[i].(collectSource); ok {
			var err error
			chains[i], err = c.chain(ctx, domain, excluded)
			return nil, err
		}
		return sources[i].Names(ctx, domain)
	})
	for _, c := range chains {
		if c != nil {
			chain = c
			break
		}
	}
	for i, a := range answers {
		switch {
		case a.Truncated != "":
			// The names are good, only incomplete (#272).
			forward(ctx, out, Event{Kind: KindNotice, Notice: NoticeSource,
				Message: fmt.Sprintf("Sources[%d]: %s; scanning its %d names", i, a.Truncated, len(a.Names))})
		case !a.Fetched:
			forward(ctx, out, Event{Kind: KindNotice, Notice: NoticeSource,
				Message: fmt.Sprintf("Sources[%d]: %s; scanning without its names", i, a.Err)})
			failed = append(failed, sourceLabel(sources[i], i))
			continue
		}
		proposals = append(proposals, candidates.Proposal{Source: sourceLabel(sources[i], i), Names: a.Names})
	}
	return proposals, failed, chain
}
