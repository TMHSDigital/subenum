package passes

import (
	"context"
	"fmt"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/dnssecwire"
)

// matchBlocks bounds the SHA-1 blocks (dnssecwire.HashBlocks) spent
// hashing one target's candidates with its chain's parameters: over a
// million names at the most iterations and the longest salt a collection
// allows, far more at the usual ones.
const matchBlocks = 1 << 27

// matchCheckEvery is how many candidates are hashed between looks at the
// context, so Ctrl-C ends the matching promptly.
const matchCheckEvery = 1024

// NSEC3Matches hashes target's candidates (entries, then extra) with the
// chain's parameters and returns the root indexes of those whose hash the
// chain holds, in candidate order, and their names relative to target
// (#477). Names excluded reports out of scope are left out: the scan
// never tests them. checked is how many candidates were hashed: fewer than
// all when ctx ended or the hashing budget ran out.
func NSEC3Matches(ctx context.Context, target string, entries, extra []string, chain *dns.NSEC3Chain, excluded func(string) bool) (first []int, names []string, checked int) {
	if chain == nil || len(chain.Hashes) == 0 {
		return nil, nil, len(entries) + len(extra)
	}
	budget := matchBlocks
	check := func(i int, rel string) bool {
		if i%matchCheckEvery == 0 && ctx.Err() != nil {
			return false
		}
		name := rel + "." + target
		if excluded != nil && excluded(name) {
			return true
		}
		cost := dnssecwire.HashBlocks(name, chain.Params)
		if cost > budget {
			return false
		}
		budget -= cost
		if chain.Has(dnssecwire.Hash(name, chain.Params)) {
			first = append(first, i)
			names = append(names, rel)
		}
		return true
	}
	for i, e := range entries {
		if !check(i, e) {
			return first, names, i
		}
	}
	for i, e := range extra {
		if !check(len(entries)+i, e) {
			return first, names, len(entries) + i
		}
	}
	return first, names, len(entries) + len(extra)
}

// NSEC3Narrow keeps the permutations of target whose hash the chain holds,
// when the chain is complete and the zone does not use opt-out: then no
// other name can exist (#477). Otherwise, or when ctx ends or the hashing
// budget runs out before every permutation is hashed, it returns perms
// unchanged and false.
func NSEC3Narrow(ctx context.Context, target string, perms []string, chain *dns.NSEC3Chain) ([]string, bool) {
	if chain == nil || !chain.Complete || chain.Params.OptOut {
		return perms, false
	}
	budget := matchBlocks
	var kept []string
	for i, p := range perms {
		if i%matchCheckEvery == 0 && ctx.Err() != nil {
			return perms, false
		}
		name := p + "." + target
		cost := dnssecwire.HashBlocks(name, chain.Params)
		if cost > budget {
			return perms, false
		}
		budget -= cost
		if chain.Has(dnssecwire.Hash(name, chain.Params)) {
			kept = append(kept, p)
		}
	}
	return kept, true
}

// NSEC3MatchedNote is the notice that matched of target's candidates are in
// its NSEC3 chain and are tested first (#477, #608).
func NSEC3MatchedNote(matched int, target string) string {
	return fmt.Sprintf("NSEC3 collection: %d of the candidates under %s are in the chain; testing them first", matched, target)
}

// NSEC3PartialNote is the notice that the hashing budget let only the first
// checked of all the candidates be matched against the chain (#477, #608).
func NSEC3PartialNote(checked, all int) string {
	return fmt.Sprintf("NSEC3 collection: hashing the candidates with the zone's parameters reached its limit; only the first %d of %d were matched", checked, all)
}

// NSEC3Narrowed is the notice that a complete NSEC3 chain narrowed the
// permute pass's all candidates to the kept it holds (#477).
func NSEC3Narrowed(kept, all int) string {
	return fmt.Sprintf("the NSEC3 chain is complete; testing only the %d of %d candidates it holds", kept, all)
}
