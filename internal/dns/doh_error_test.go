package dns

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestDoHErrorsNameTheServerOnly checks that a lookup through a DoH
// resolver that cannot be reached fails with an error naming the server by
// scheme and host only: the URL's path and query, which can hold a
// credential, stay out of the error, and so out of every warning and log
// line built from it.
func TestDoHErrorsNameTheServerOnly(t *testing.T) {
	const server = "https://127.0.0.1:1/q/t0ken?key=k3y"
	r := NewResolver(2*time.Second, server)
	_, err := r.LookupHost(context.Background(), "example.com")
	if err == nil {
		t.Fatal("a lookup through a closed port succeeded")
	}
	if text := err.Error(); strings.Contains(text, "t0ken") || strings.Contains(text, "k3y") {
		t.Errorf("error carries the DoH path or query: %s", text)
	}
	if text := dohError(server, &url.Error{Op: "Post", URL: server, Err: errors.New("connection refused")}).Error(); strings.Contains(text, "t0ken") || !strings.Contains(text, "https://127.0.0.1:1/…") {
		t.Errorf("dohError = %s", text)
	}
}
