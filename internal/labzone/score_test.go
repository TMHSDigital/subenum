package labzone

import (
	"reflect"
	"strings"
	"testing"
)

// TestScore covers #529: a scan is scored against the names the zone
// defines, in file order with the types that find them; failing names are
// listed apart, and a result the zone does not define is a false positive.
func TestScore(t *testing.T) {
	zone, err := Parse(strings.NewReader("@ A 192.0.2.1\nwww A 192.0.2.10\nwww AAAA 2001:db8::10\nblog CNAME gone.example.net.\n" +
		"*.dev A 192.0.2.99\nslow TIMEOUT\nold NXDOMAIN\n_sip._tcp SRV 10 5 5060 www\n"))
	if err != nil {
		t.Fatal(err)
	}
	defined, failing := zone.Names("lab.example")
	want := []Name{
		{Name: "www.lab.example", Types: []string{"A", "AAAA"}},
		{Name: "blog.lab.example", Types: []string{"CNAME"}},
		{Name: "_sip._tcp.lab.example", Types: []string{"SRV"}},
	}
	if !reflect.DeepEqual(defined, want) || !reflect.DeepEqual(failing, []string{"slow.lab.example"}) {
		t.Errorf("Names: %+v, failing %v", defined, failing)
	}
	got := zone.Score("lab.example", []string{"WWW.lab.example.", "x.dev.lab.example", "www.lab.example"}, nil)
	wantScore := Score{Defined: 3, Found: 1, Missed: want[1:], Failing: []string{"slow.lab.example"}, Undefined: []string{"x.dev.lab.example"}}
	if !reflect.DeepEqual(got, wantScore) {
		t.Errorf("Score:\n got %+v\nwant %+v", got, wantScore)
	}
	// An out-of-scope name is neither defined nor missed.
	scoped := zone.Score("lab.example", []string{"www.lab.example"}, func(n string) bool { return n == "blog.lab.example" })
	if scoped.Defined != 2 || len(scoped.Missed) != 1 || scoped.Missed[0].Name != "_sip._tcp.lab.example" {
		t.Errorf("with blog out of scope: %+v", scoped)
	}
}
