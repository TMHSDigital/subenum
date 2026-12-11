package cli

import (
	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/dnssecwire"
)

// nsec3Matches hashes target's candidates (entries, then extra) with the
// chain's parameters and returns the root indexes of those whose hash the
// chain holds, in candidate order, and their names relative to target
// (#477). Names excluded reports out of scope are left out: the scan
// never tests them.
func nsec3Matches(target string, entries, extra []string, chain *dns.NSEC3Chain, excluded func(string) bool) (first []int, names []string) {
	if chain == nil || len(chain.Hashes) == 0 {
		return nil, nil
	}
	check := func(i int, rel string) {
		name := rel + "." + target
		if excluded != nil && excluded(name) {
			return
		}
		if chain.Has(dnssecwire.Hash(name, chain.Params)) {
			first = append(first, i)
			names = append(names, rel)
		}
	}
	for i, e := range entries {
		check(i, e)
	}
	for i, e := range extra {
		check(len(entries)+i, e)
	}
	return first, names
}

// nsec3Narrow keeps the permutations of target whose hash the chain holds,
// when the chain is complete and the zone does not use opt-out: then no
// other name can exist (#477). Otherwise it returns perms unchanged and
// false.
func nsec3Narrow(target string, perms []string, chain *dns.NSEC3Chain) ([]string, bool) {
	if chain == nil || !chain.Complete || chain.Params.OptOut {
		return perms, false
	}
	var kept []string
	for _, p := range perms {
		if chain.Has(dnssecwire.Hash(p+"."+target, chain.Params)) {
			kept = append(kept, p)
		}
	}
	return kept, true
}
