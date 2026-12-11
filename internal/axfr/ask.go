package axfr

import (
	"strings"
	"time"

	"github.com/TMHSDigital/subenum/internal/dns"
)

// Ask is what a front end asks of a target's name servers before a scan:
// a zone transfer (-axfr), an NSEC walk (-nsec-walk) or both. The command
// line, the TUI, the library and the MCP server all build their attempt's
// Options from one (#472), so the walk's bounds are wired the same way
// everywhere.
type Ask struct {
	Transfer bool // ask each name server for a full zone transfer
	Walk     bool // walk a zone the probe finds signed with plain NSEC
	Collect  bool // collect the NSEC3 chain of a zone the probe finds signed with NSEC3 (#477)

	Resolver string        // finds the name servers and their addresses
	Port     string        // the transfers' and the probe's port; "" is 53
	Server   string        // a lab's server, which receives every zone query (#434); "" outside a lab
	Timeout  time.Duration // of one lookup

	// The walk's bounds: it sends at most MaxQueries queries (0 is
	// unlimited), paced at Rate per second (0 is unpaced), each up to
	// Attempts times when the network fails (below 1 is once, #482), and
	// none after Deadline (zero for none).
	MaxQueries int
	Rate       int
	Attempts   int
	Deadline   time.Time
	// WalkAfter goes on with a walk a network failure ended, from its
	// Result.WalkResume, instead of starting at the apex (#482).
	WalkAfter string

	// Skip reports names out of scope (-exclude): such name servers are
	// neither resolved nor contacted (#372), and the walk neither returns
	// nor asks about such names. Nil skips none.
	Skip func(name string) bool

	// Info receives findings and unexpected failures; Debug detail worth
	// showing only on request. Nil discards them.
	Info, Debug func(format string, args ...any)
}

// Options returns the options of the attempt a describes.
func (a Ask) Options() Options {
	o := Options{
		Resolver:   a.Resolver,
		Port:       a.Port,
		Server:     a.Server,
		Timeout:    a.Timeout,
		Info:       a.Info,
		Debug:      a.Debug,
		Skip:       a.Skip,
		NoTransfer: !a.Transfer,
	}
	if a.Collect {
		// The collection has its own cap, the -max-queries number, as the
		// walk does (#477).
		o.Collect = &dns.CollectOptions{
			Timeout:    a.Timeout,
			MaxQueries: a.MaxQueries,
			Limiter:    dns.NewRateLimiter(a.Rate),
			Deadline:   a.Deadline,
			Attempts:   a.Attempts,
		}
	}
	if a.Walk {
		o.Walk = &dns.WalkOptions{
			Timeout:    a.Timeout,
			MaxQueries: a.MaxQueries,
			Limiter:    dns.NewRateLimiter(a.Rate),
			Deadline:   a.Deadline,
			Skip:       a.Skip,
			Attempts:   a.Attempts,
			After:      a.WalkAfter,
		}
	}
	return o
}

// Without names what the scan goes on without when the attempt a describes
// fails: "a zone transfer", "an NSEC walk" or "a zone transfer or an NSEC
// walk".
func (a Ask) Without() string {
	var parts []string
	if a.Transfer {
		parts = append(parts, "a zone transfer")
	}
	if a.Walk {
		parts = append(parts, "an NSEC walk")
	}
	if a.Collect {
		parts = append(parts, "an NSEC3 collection")
	}
	switch len(parts) {
	case 0:
		return "a zone transfer"
	case 1:
		return parts[0]
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " or " + parts[len(parts)-1]
}
