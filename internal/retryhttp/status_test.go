package retryhttp

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
)

// TestStatusErrorUsesTheCode checks that a failed request's error names
// the status by its code and Go's text for it, not by the reason phrase
// the server sent, which can hold anything.
func TestStatusErrorUsesTheCode(t *testing.T) {
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = http.ReadRequest(bufio.NewReader(c))
			_, _ = c.Write([]byte("HTTP/1.1 404 \x1b[2Jcleared\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			_ = c.Close()
		}
	}()
	_, err = Get(context.Background(), http.DefaultClient, "test lookup", func(ctx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, "http://"+ln.Addr().String()+"/", nil)
	})
	se, ok := errors.AsType[*StatusError](err)
	if !ok || se.Code != 404 || se.Status != "404 Not Found" || strings.ContainsRune(err.Error(), 0x1b) {
		t.Errorf("error %v (%+v), want 404 Not Found with no server text", err, se)
	}
}
