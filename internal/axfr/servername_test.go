package axfr

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/TMHSDigital/subenum/internal/dns"
	"github.com/TMHSDigital/subenum/internal/dnstest"
)

// TestNameServersErrorNamesTheQueriedServer covers #615: the name server
// lookup goes to the configured resolver only, so when it fails its error
// names that resolver, never the machine's own system resolver, which Go's
// resolver would put there and which saw no query.
func TestNameServersErrorNamesTheQueriedServer(t *testing.T) {
	srv := dnstest.Start(t, func(dnstest.Query) dnstest.Reply { return dnstest.ServFail })
	resolver := dns.NewResolver(2*time.Second, srv.Addr)
	defer dns.CloseIdleConnections(resolver)
	_, _, err := NameServers(context.Background(), resolver, "example.test", Options{Timeout: 2 * time.Second})
	if !errors.Is(err, ErrLookupFailed) {
		t.Fatalf("err = %v, want ErrLookupFailed", err)
	}
	if msg := err.Error(); !strings.Contains(msg, " on "+srv.Addr+":") {
		t.Errorf("error %q does not name the queried server %s", msg, srv.Addr)
	}
}
