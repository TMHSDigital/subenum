package cli

import (
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/TMHSDigital/subenum/internal/dnstest"
	"golang.org/x/net/dns/dnsmessage"
)

// TestE2ENoWordlist covers #527: -no-wordlist tests only the names a
// candidate flag adds, here -srv's service names, and no wordlist entry;
// -dry-run counts only those names; and the flag is refused without a
// candidate flag or beside one that names the main pass's entries.
func TestE2ENoWordlist(t *testing.T) {
	t.Parallel()
	var (
		mu    sync.Mutex
		asked []string
	)
	srv := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		mu.Lock()
		asked = append(asked, q.Name)
		mu.Unlock()
		switch {
		case q.Name == "example.com":
			return dnstest.Reply{}
		case q.Name == "_sip._tcp.example.com" && q.Type == dnsmessage.TypeSRV:
			return dnstest.Reply{SRV: []string{"10 5 5060 sip.example.com"}}
		case q.Name == "_sip._tcp.example.com":
			return dnstest.Reply{}
		}
		return dnstest.NXDomain
	})
	args := append(localArgs("-dns-server", srv.Addr, "-type", "A,SRV", "-progress=false", "-format", "jsonl", "-no-wordlist", "-srv"), "example.com")
	code, out := runCLIWith(t, runArgs{args: args})
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	got := seenResults(t, out)
	if r := got["_sip._tcp.example.com"]; !slices.Equal(r.Sources, []string{"srv"}) {
		t.Errorf("_sip._tcp: %+v, want it found with source srv", r)
	}
	if len(got) != 1 {
		t.Errorf("%d results, want only the service name: %v", len(got), got)
	}
	if code, out := runCLIMergedWith(t, runArgs{args: append([]string{"-v"}, args...)}); code != exitOK || !strings.Contains(out, "Wordlist: none (-no-wordlist)") || strings.Contains(out, "No -w given") {
		t.Errorf("header: exit %d\n%s", code, out)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, name := range asked {
		if strings.HasPrefix(name, "www.") || strings.HasPrefix(name, "mail.") {
			t.Errorf("a bundled-list name was asked: %s", name)
		}
	}

	_, plans := dryRunPlans(t, "-simulate", "-type", "A,SRV", "-no-wordlist", "-srv", "example.com")
	if len(plans) != 1 || plans[0].Candidates != len(srvNames()) {
		t.Errorf("dry run: %+v, want %d candidates", plans, len(srvNames()))
	}

	wl := writeFile(t, "wl.txt", "www\n")
	seeds := writeFile(t, "seeds.txt", "www.example.com\n")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-no-wordlist"}, "-no-wordlist needs -ct, -sources, -names, -axfr, -nsec-walk or -srv"},
		{[]string{"-no-wordlist", "-srv", "-type", "SRV", "-w", wl}, "-no-wordlist cannot be used with -w"},
		{[]string{"-no-wordlist", "-srv", "-type", "SRV", "-hosts", wl}, "-no-wordlist cannot be used with -hosts"},
		{[]string{"-no-wordlist", "-srv", "-type", "SRV", "-recursive"}, "-recursive with -no-wordlist needs -recursive-w"},
		{[]string{"-no-wordlist", "-permute-only", "-seeds", seeds}, "-no-wordlist"},
	} {
		code, out := runCLIMerged(t, append(append([]string{"-simulate"}, c.args...), "example.com")...)
		if code == exitOK || !strings.Contains(out, c.want) {
			t.Errorf("%v: exit %d, want an error naming %q\n%s", c.args, code, c.want, out)
		}
	}
}
