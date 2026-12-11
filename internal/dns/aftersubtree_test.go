package dns

import "testing"

// TestAfterSubtree covers #560: the first name after a subtree, with the
// label's last octet raised in canonical order where \000 does not fit.
func TestAfterSubtree(t *testing.T) {
	l62 := string(make([]byte, 62))
	for _, tc := range []struct{ label, want string }{
		{"www", "www\x00.example.test"},
		{l62 + "a", l62 + "b.example.test"},
		{l62 + "-", l62 + "/.example.test"}, // not a dot
		{l62 + "@", l62 + "[.example.test"}, // past the upper case letters
		{l62[:61] + "a\xff", l62[:61] + "b.example.test"},
		{string([]byte{0xff}), "\xff\x00.example.test"},
	} {
		if got := afterSubtree(tc.label, "example.test"); got != tc.want {
			t.Errorf("afterSubtree(%q) = %q, want %q", tc.label, got, tc.want)
		}
	}
	allFF := make([]byte, 63)
	for i := range allFF {
		allFF[i] = 0xff
	}
	if got := afterSubtree(string(allFF), "example.test"); got != "" {
		t.Errorf("all \\377 label: %q, want none", got)
	}
}
