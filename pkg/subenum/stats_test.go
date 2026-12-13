package subenum

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/scan"
)

// engineOnlyStats are scan.Stats fields the library deliberately keeps to
// itself.
var engineOnlyStats = map[string]bool{
	"RootDone": true, // the CLI's -resume point
	"Repeat":   true, // what a CLI -resume repeats (#341)
	"Pending":  true, // what a CLI -resume retries (#315)
	"Servers":  true, // -dns-server list accounting for -stats, as the -r pool's is CLI-only (#567)
}

// libraryOnlyStats are Stats fields no scan.Stats field maps to: run sets
// them from the PTR pass (#476).
var libraryOnlyStats = map[string]bool{"PTRAddresses": true, "PTRCandidates": true, "PTRFailed": true, "PTRExpired": true,
	"SourcesFailed": true, // run sets it from Config.Sources (#563)
	"Checkpoint":    true} // run sets it when the scan stopped early (#609)

// bump changes v away from its current value, whatever its kind.
func bump(t *testing.T, v reflect.Value) {
	t.Helper()
	switch v.Kind() {
	case reflect.Int64:
		v.SetInt(v.Int() + 1)
	case reflect.Bool:
		v.SetBool(!v.Bool())
	case reflect.Slice:
		switch v.Type().Elem() {
		case reflect.TypeFor[string]():
			v.Set(reflect.Append(v, reflect.ValueOf("a.example.com")))
		case reflect.TypeFor[dns.Record]():
			v.Set(reflect.Append(v, reflect.ValueOf(dns.Record{Type: "A", Value: "192.0.2.1"})))
		default:
			v.Set(reflect.Append(v, reflect.New(v.Type().Elem()).Elem()))
		}
	case reflect.Struct:
		bump(t, v.Field(0))
	default:
		t.Fatalf("no way to bump a %s field; extend bump", v.Type())
	}
}

// TestStatsCoversEveryEngineField is the drift guard of #162: a field added
// to scan.Stats or Stats without updating stats fails here.
func TestStatsCoversEveryEngineField(t *testing.T) {
	zero := stats(scan.Stats{})
	var all scan.Stats
	st := reflect.TypeOf(all)
	for i := range st.NumField() {
		name := st.Field(i).Name
		bump(t, reflect.ValueOf(&all).Elem().Field(i))
		if engineOnlyStats[name] {
			continue
		}
		var one scan.Stats
		bump(t, reflect.ValueOf(&one).Elem().Field(i))
		if reflect.DeepEqual(stats(one), zero) {
			t.Errorf("scan.Stats.%s does not reach subenum.Stats; map it in stats() or list it in engineOnlyStats", name)
		}
	}
	got := reflect.ValueOf(stats(all))
	for i := range got.NumField() {
		if got.Field(i).IsZero() && !libraryOnlyStats[got.Type().Field(i).Name] {
			t.Errorf("subenum.Stats.%s is never set from scan.Stats", got.Type().Field(i).Name)
		}
	}
	// engineStats is stats' inverse (#263): every field survives the round
	// trip, so Stats.Verdict sees what the engine saw.
	all.RootDone, all.Repeat, all.Pending, all.Servers = 0, scan.Repeat{}, nil, nil
	if back := engineStats(stats(all)); !reflect.DeepEqual(back, all) {
		t.Errorf("engineStats(stats(s)) = %+v, want %+v", back, all)
	}
}

// TestStatsVerdict: the public verdict follows the engine's rules and names
// Config fields in its reason (#263).
func TestStatsVerdict(t *testing.T) {
	for _, tc := range []struct {
		s           Stats
		interrupted bool
		want        string
		reason      string
	}{
		{Stats{NXDomain: 10, Found: 2}, false, VerdictComplete, ""},
		{Stats{NXDomain: 8, Skipped: 2}, false, VerdictDegraded, "MaxQueries"},
		{Stats{NXDomain: 8, Skipped: 2, Expired: true}, false, VerdictDegraded, "MaxDuration"},
		{Stats{NXDomain: 1, Timeout: 9}, false, VerdictUnreliable, ""},
		{Stats{NXDomain: 5}, true, VerdictDegraded, ""},
		// #504: reverse lookups that failed leave the PTR pass incomplete.
		{Stats{NXDomain: 10, Found: 2, PTRAddresses: 2, PTRFailed: 1}, false, VerdictDegraded, "PTR pass: 1 of 2 reverse lookups failed"},
		{Stats{NXDomain: 10, Found: 2, PTRAddresses: 500, PTRFailed: 1}, false, VerdictComplete, ""},
	} {
		v, reason := tc.s.Verdict(tc.interrupted)
		if v != tc.want || !strings.Contains(reason, tc.reason) || strings.Contains(reason, "{") {
			t.Errorf("%+v (interrupted %v): %s (%s), want %s naming %q", tc.s, tc.interrupted, v, reason, tc.want, tc.reason)
		}
	}
}

// TestScanSourcesAreTheCallersOwn covers #541: a result's Sources is the
// caller's to edit. It used to be a slice shared by every result with the
// same sources, so an edit showed in later results and later scans.
func TestScanSourcesAreTheCallersOwn(t *testing.T) {
	cfg := Config{Domain: "example.com", Words: []string{"www", "api", "mail"}, Simulate: true, Seed: 1, HitRate: 100}
	first, _, err := Scan(context.Background(), cfg)
	if err != nil || len(first) != 3 {
		t.Fatalf("first scan: %d results, err %v", len(first), err)
	}
	first[0].Sources[0] = "edited"
	if first[1].Sources[0] != "wordlist" {
		t.Errorf("editing one result's Sources changed another's: %v", first[1].Sources)
	}
	second, _, err := Scan(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range second {
		if len(r.Sources) != 1 || r.Sources[0] != "wordlist" {
			t.Errorf("%s in a later scan has Sources %v, want [wordlist]", r.Name, r.Sources)
		}
	}
}

// TestScanErrorOnlyWhenCutShort covers #541: when the context has ended by
// the time Scan returns, its error is reported only if the scan may have
// left candidates untested, not for a scan that had finished.
func TestScanErrorOnlyWhenCutShort(t *testing.T) {
	for _, tc := range []struct {
		name string
		done Event
		ptr  bool
		want bool
	}{
		{"finished", Event{Kind: KindDone, Processed: 10, Total: 10}, false, false},
		{"names left", Event{Kind: KindDone, Processed: 7, Total: 10}, false, true},
		{"stopped in its checks", Event{Kind: KindDone, Stopped: true}, false, true},
		{"finished, with a PTR pass that may not have", Event{Kind: KindDone, Processed: 10, Total: 10}, true, true},
	} {
		if got := CutShort(tc.done, tc.ptr); got != tc.want {
			t.Errorf("%s: cut short %v, want %v", tc.name, got, tc.want)
		}
	}
	// A context already cancelled still gives its error.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := Scan(ctx, Config{Domain: "example.com", Words: []string{"www"}, Simulate: true, Seed: 1}); !errors.Is(err, context.Canceled) {
		t.Errorf("a scan under a cancelled context: err = %v, want context.Canceled", err)
	}
}
