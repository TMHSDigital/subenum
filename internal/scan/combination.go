package scan

import (
	"errors"
	"slices"

	"github.com/TMHSDigital/subenum/internal/dns"
)

// Errors the cross-option rules return (#581). Each front end words them in
// its own terms (a flag, a form field, a Config field), matching on these
// with errors.Is, so the rule is written once and the wording stays theirs.
var (
	// ErrServiceNamesNeedSRV: service names (-srv, #419) have SRV records
	// and rarely an address, so without SRV among the types their lookups
	// would find nothing.
	ErrServiceNamesNeedSRV = errors.New("service names need SRV among the record types")
	// ErrPTRNeedsAddresses: the PTR pass (-ptr, #436) starts from the
	// addresses the scan finds, so it needs A or AAAA among the types.
	ErrPTRNeedsAddresses = errors.New("PTR lookups need A or AAAA among the record types")
	// ErrNoCandidates: with no wordlist (-no-wordlist, #527), the names the
	// other inputs add are the only candidates, so one of them is needed.
	ErrNoCandidates = errors.New("no wordlist, and no other input adds names to test")
)

// Combination holds the facts the rules that combine settings look at
// (#581). The CLI, the TUI, pkg/subenum and the MCP tools each fill one in
// and call Check, CheckTypes or CheckNames, instead of each writing its own
// copy of the rules. Conflicts that only one front end has (the CLI's
// layered defaults, -permute-only, -recursive-w; the TUI's Lab Scenario) and
// the -hosts conflicts, which differ on purpose between them, stay in the
// front ends.
type Combination struct {
	// Types are the record types to look up, already parsed; nil means
	// dns.DefaultTypes, as it does in Config.
	Types []string
	// ServiceNames looks up the built-in service names (-srv).
	ServiceNames bool
	// PTR runs the PTR pass after the scan (-ptr).
	PTR bool
	// NoWordlist is set when the main pass has no wordlist entries.
	NoWordlist bool
	// Sources is set when passive sources (CT included) add names.
	Sources bool
	// ZoneNames is set when a zone transfer or an NSEC walk adds names.
	ZoneNames bool
}

// Check applies every rule: CheckTypes, then CheckNames.
func (c Combination) Check() error {
	if err := c.CheckTypes(); err != nil {
		return err
	}
	return c.CheckNames()
}

// CheckTypes applies the rules on the record types: ErrServiceNamesNeedSRV
// and ErrPTRNeedsAddresses, in that order.
func (c Combination) CheckTypes() error {
	types := c.Types
	if types == nil {
		types = dns.DefaultTypes
	}
	switch {
	case c.ServiceNames && !slices.Contains(types, "SRV"):
		return ErrServiceNamesNeedSRV
	case c.PTR && !slices.Contains(types, "A") && !slices.Contains(types, "AAAA"):
		return ErrPTRNeedsAddresses
	}
	return nil
}

// CheckNames returns ErrNoCandidates when there is no wordlist and nothing
// else adds names to test.
func (c Combination) CheckNames() error {
	if c.NoWordlist && !c.Sources && !c.ZoneNames && !c.ServiceNames {
		return ErrNoCandidates
	}
	return nil
}
