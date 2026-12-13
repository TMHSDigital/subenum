// Package libhook gives subenum's own front ends a pkg/subenum scan with
// engine settings the library's Config does not expose, without putting them
// in the library's API (#367). pkg/subenum registers its scan in an init
// function, so Run works in any program that imports the library.
package libhook

import (
	"context"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// Hooks are what a front end adds to a library scan.
type Hooks struct {
	// Tweak, if set, changes the engine's options once Config's are set.
	Tweak func(*scan.Options)
	// Permute, if set, asks for the command line's permute pass between
	// the scan and the PTR pass (#506); the library fills it in.
	Permute *Permutation
	// NSEC3, if set, orders the scan's candidates by a chain the front end
	// gathered, as an NSEC3Collect source's does (#608); the library fills
	// in Matched.
	NSEC3 *NSEC3Order
}

// NSEC3Order is an NSEC3 chain gathered before a library scan: the
// candidates whose hash it holds are tested first, and a complete chain
// narrows the permute pass, as -nsec3-collect does (#477).
type NSEC3Order struct {
	Chain   *dns.NSEC3Chain
	Matched int // candidates whose hash the chain holds
}

// Permutation is what a library scan's permute pass did. Its results are
// sent with the scan's, with Sources ["permute"]; its counts, notices and
// error are kept here, apart from the scan's.
type Permutation struct {
	Ran        bool       // the scan ended well enough for the pass to follow
	Seeds      int        // names the variants were built from
	Candidates int        // variants not already tested
	Capped     bool       // the variants stopped at candidates.MaxPermutations
	Spent      bool       // the scan left no MaxQueries: no variant was tested
	Final      scan.Event // the pass's EventDone; untested candidates count as skipped
	Stats      any        // Final's counts as a subenum.Stats
	Error      string     // the pass's fatal error, if any
	Notices    []string   // the pass's notices
}

// run is pkg/subenum's scan, a func(context.Context, subenum.Config,
// Hooks) (<-chan subenum.Event, error). It is held as any because this
// package cannot import pkg/subenum, which imports it.
var run any

// Register records pkg/subenum's scan; its init calls it.
func Register[C, E any](f func(context.Context, C, Hooks) (<-chan E, error)) {
	run = f
}

// Run is subenum.Run(ctx, cfg) with h's additions. C and E are
// subenum.Config and subenum.Event.
func Run[C, E any](ctx context.Context, cfg C, h Hooks) (<-chan E, error) {
	return run.(func(context.Context, C, Hooks) (<-chan E, error))(ctx, cfg, h)
}
