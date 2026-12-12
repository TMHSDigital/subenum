package mcp

import (
	"context"
	"encoding/json"
	"io"
	"testing"
	"time"
)

// blockedWriter is a client that keeps stdout open but stops reading: every
// Write blocks until release is closed.
type blockedWriter struct {
	writing chan struct{}
	release chan struct{}
}

func (w *blockedWriter) Write(p []byte) (int, error) {
	select {
	case w.writing <- struct{}{}:
	default:
	}
	<-w.release
	return len(p), nil
}

// TestServeReturnsOnCancelWhileWriteBlocks covers #592: cancelling Serve's
// context, as SIGTERM or Ctrl+C does, ends it even while a reply write is
// blocked on a client that stopped reading.
func TestServeReturnsOnCancelWhileWriteBlocks(t *testing.T) {
	orig := stopGrace
	stopGrace = 50 * time.Millisecond
	t.Cleanup(func() { stopGrace = orig })

	quick := Tool{
		Name:        "quick",
		InputSchema: json.RawMessage(`{"type":"object"}`),
		Call:        func(context.Context, json.RawMessage) Result { return Result{Text: "done"} },
	}
	w := &blockedWriter{writing: make(chan struct{}, 1), release: make(chan struct{})}
	t.Cleanup(func() { close(w.release) })
	inR, inW := io.Pipe()
	t.Cleanup(func() { _ = inW.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- (&Server{Tools: []Tool{quick}}).Serve(ctx, inR, w) }()
	if _, err := io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"quick"}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.writing:
	case <-time.After(5 * time.Second):
		t.Fatal("the reply was never written")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Error("Serve returned nil after cancellation, want the context error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after its context was cancelled while a reply write was blocked")
	}
}
