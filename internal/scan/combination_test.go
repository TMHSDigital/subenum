package scan

import (
	"errors"
	"testing"
)

// TestCombinationCheck lists each cross-option rule the front ends share
// (#581), with the combinations that pass and the error each one that fails
// returns.
func TestCombinationCheck(t *testing.T) {
	for _, tc := range []struct {
		name string
		c    Combination
		want error
	}{
		{"defaults", Combination{}, nil},
		{"service names with SRV", Combination{Types: []string{"A", "SRV"}, ServiceNames: true}, nil},
		{"service names with SRV only", Combination{Types: []string{"SRV"}, ServiceNames: true}, nil},
		{"service names without SRV", Combination{Types: []string{"A", "AAAA"}, ServiceNames: true}, ErrServiceNamesNeedSRV},
		{"service names with the default types", Combination{ServiceNames: true}, ErrServiceNamesNeedSRV},
		{"PTR with the default types", Combination{PTR: true}, nil},
		{"PTR with A", Combination{Types: []string{"A"}, PTR: true}, nil},
		{"PTR with AAAA", Combination{Types: []string{"AAAA", "MX"}, PTR: true}, nil},
		{"PTR without A or AAAA", Combination{Types: []string{"CNAME", "TXT"}, PTR: true}, ErrPTRNeedsAddresses},
		{"service names checked before PTR", Combination{Types: []string{"MX"}, ServiceNames: true, PTR: true}, ErrServiceNamesNeedSRV},
		{"no wordlist and nothing else", Combination{NoWordlist: true}, ErrNoCandidates},
		{"no wordlist with sources", Combination{NoWordlist: true, Sources: true}, nil},
		{"no wordlist with zone names", Combination{NoWordlist: true, ZoneNames: true}, nil},
		{"no wordlist with service names", Combination{Types: []string{"SRV"}, NoWordlist: true, ServiceNames: true}, nil},
		{"types checked before names", Combination{Types: []string{"A"}, NoWordlist: true, ServiceNames: true}, ErrServiceNamesNeedSRV},
		{"no wordlist with other types", Combination{Types: []string{"MX"}, NoWordlist: true}, ErrNoCandidates},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.c.Check(); !errors.Is(err, tc.want) || (err == nil) != (tc.want == nil) {
				t.Errorf("Check() = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestCombinationCheckSplit checks that CheckTypes and CheckNames each apply
// only their own rules, so a front end can run them at different points.
func TestCombinationCheckSplit(t *testing.T) {
	names := Combination{NoWordlist: true}
	if err := names.CheckTypes(); err != nil {
		t.Errorf("CheckTypes() on a names-only failure = %v, want nil", err)
	}
	types := Combination{Types: []string{"MX"}, ServiceNames: true}
	if err := types.CheckNames(); err != nil {
		t.Errorf("CheckNames() on a types-only failure = %v, want nil", err)
	}
}
