package axfr

import (
	"testing"

	"github.com/TMHSDigital/subenum/internal/dns"
)

// TestCollectRefusal covers #554: -nsec3-collect runs only on a zone signed
// with NSEC3, SHA-1 and at most dns.MaxNSEC3Iterations extra iterations.
func TestCollectRefusal(t *testing.T) {
	for _, tc := range []struct {
		denial dns.Denial
		params *dns.NSEC3Params
		refuse bool
	}{
		{dns.DenialNSEC, nil, true},
		{dns.DenialNone, nil, true},
		{"", nil, true},
		{dns.DenialNSEC3, nil, true},
		{dns.DenialNSEC3, &dns.NSEC3Params{Algorithm: 2}, true},
		{dns.DenialNSEC3, &dns.NSEC3Params{Algorithm: 1, Iterations: dns.MaxNSEC3Iterations + 1}, true},
		{dns.DenialNSEC3, &dns.NSEC3Params{Algorithm: 1, Iterations: dns.MaxNSEC3Iterations}, false},
		{dns.DenialNSEC3, &dns.NSEC3Params{Algorithm: 1}, false},
	} {
		if got := collectRefusal(tc.denial, tc.params); (got != "") != tc.refuse {
			t.Errorf("collectRefusal(%q, %+v) = %q; refuse %v", tc.denial, tc.params, got, tc.refuse)
		}
	}
}
