package dns

import (
	"context"
	"net/http"
	"testing"
)

// TestDoHProxy checks that a DoH server is reached through HTTPS_PROXY
// unless NO_PROXY names it, that the proxy is named by scheme and host only,
// and that other transports never use one.
func TestDoHProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://user:pass@proxy.example:3128")
	t.Setenv("NO_PROXY", "skip.example")
	if got := DoHProxy("https://dns.example/dns-query"); got != "http://proxy.example:3128" {
		t.Errorf("DoHProxy = %q, want the proxy without its credential", got)
	}
	if got := DoHProxy("https://skip.example/dns-query"); got != "" {
		t.Errorf("NO_PROXY host: %q", got)
	}
	if got := DoHProxy("8.8.8.8:53"); got != "" {
		t.Errorf("UDP server: %q", got)
	}
	proxy := dohProxy()
	req, err := newRequestForTest("https://dns.example/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	if u, err := proxy(req); err != nil || u == nil || u.Host != "proxy.example:3128" {
		t.Errorf("transport proxy %v, %v", u, err)
	}
}

func newRequestForTest(u string) (*http.Request, error) {
	return http.NewRequestWithContext(context.Background(), http.MethodPost, u, nil)
}
