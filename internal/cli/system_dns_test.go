package cli

import (
	"strings"
	"testing"

	"github.com/TMHSDigital/subenum/internal/sysdns"
)

// TestSystemDNS covers #530: -dns-server system is read from the system's
// configuration once, when the flags are parsed. -print-config shows the
// address with where it came from, and a run says which resolver it uses;
// a machine with no readable configuration gets an error naming the flag.
func TestSystemDNS(t *testing.T) {
	want, sysErr := sysdns.Server()
	f, _, _, err := parseFlagsWith([]string{"-dns-server", "System", "example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	code, out := runCLIMerged(t, "-print-config", "-dns-server", "system")
	if sysErr != nil {
		if f.systemDNSErr == nil || !strings.Contains(out, "system resolver unavailable") {
			t.Errorf("no system resolver: flags %+v\n%s", f, out)
		}
		code, out = runCLIMerged(t, "-simulate", "-dns-server", "system", "example.com")
		if code != exitUsage || !strings.Contains(out, "-dns-server system: ") {
			t.Errorf("no system resolver: exit %d\n%s", code, out)
		}
		return
	}
	if !f.systemDNS || f.dnsServer != want {
		t.Errorf("parsed -dns-server %q (system %v), want %q", f.dnsServer, f.systemDNS, want)
	}
	if code != exitOK || !strings.Contains(out, `"`+want+`"`) || !strings.Contains(out, "read from the system's configuration by -dns-server system") {
		t.Errorf("-print-config: exit %d\n%s", code, out)
	}
	wl := writeFile(t, "wl.txt", "www\n")
	if code, out := runCLIMerged(t, "-dry-run", "-simulate", "-w", wl, "-dns-server", "system", "example.com"); code != exitOK || !strings.Contains(out, "DNS server: "+want+", the system resolver") {
		t.Errorf("run header: exit %d\n%s", code, out)
	}
}

// TestSuggestSystemDNS covers #530: only a failed preflight on the default
// resolver suggests -dns-server system.
func TestSuggestSystemDNS(t *testing.T) {
	for _, tc := range []struct {
		f    cliFlags
		want bool
	}{
		{cliFlags{dnsServer: DefaultDNSServer}, true},
		{cliFlags{dnsServer: "192.0.2.53:53"}, false},
		{cliFlags{dnsServer: DefaultDNSServer, systemDNS: true}, false},
	} {
		if got := suggestSystemDNS(tc.f); got != tc.want {
			t.Errorf("%+v: %v, want %v", tc.f, got, tc.want)
		}
	}
}
