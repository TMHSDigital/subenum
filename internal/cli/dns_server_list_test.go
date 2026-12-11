package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/TMHSDigital/subenum/internal/dnstest"
	"github.com/TMHSDigital/subenum/internal/output"
)

// TestE2EDNSServerList covers #531 item 4: a -dns-server list whose first
// server refuses every query still finds every name through the second, and
// the report names both servers.
func TestE2EDNSServerList(t *testing.T) {
	t.Parallel()
	refusing := dnstest.Start(t, func(dnstest.Query) dnstest.Reply { return dnstest.Refused })
	answering := dnstest.Start(t, func(q dnstest.Query) dnstest.Reply {
		if strings.HasPrefix(q.Name, "host") && q.Type == dnsmessage.TypeA {
			return dnstest.Reply{A: []string{"192.0.2.10"}}
		}
		return dnstest.NXDomain
	})
	words := []string{"host1", "host2", "host3", "host4", "host5", "host6", "nope1", "nope2"}
	wl := writeFile(t, "wl.txt", strings.Join(words, "\n")+"\n")
	stats := filepath.Join(t.TempDir(), "run.json")
	list := refusing.Addr + "," + answering.Addr
	code, out := runCLIWith(t, runArgs{args: append(localArgs("-format", "jsonl", "-dns-server", list,
		"-type", "A", "-progress=false", "-no-abort", "-stats", stats, "-w", wl), "example.com")})
	for i := 1; i <= 6; i++ {
		if !strings.Contains(out, `"subdomain":"host`+string(rune('0'+i))+`.example.com"`) {
			t.Fatalf("exit %d, results %q: want host1 to host6 found through the second server", code, out)
		}
	}
	data, err := os.ReadFile(stats)
	if err != nil {
		t.Fatal(err)
	}
	var s output.Summary
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	if s.Resolver != list {
		t.Errorf("report resolver %q, want the list %q", s.Resolver, list)
	}
}
