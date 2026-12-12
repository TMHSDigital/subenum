//go:build unix

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestE2ESIGTERMExits143 covers #82: SIGTERM (container stop, systemd) exits
// 143, not the SIGINT code 130.
func TestE2ESIGTERMExits143(t *testing.T) {
	var words strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&words, "w%d\n", i)
	}
	wl := writeFile(t, "wl.txt", words.String())

	// 200 names at -rate 10 would take 20s; the signal, sent once the first
	// result is out rather than after a fixed sleep (#260), ends it early.
	code, _ := runCLIUntilLines(t, 1, func() { _ = syscall.Kill(syscall.Getpid(), syscall.SIGTERM) }, runArgs{
		args: []string{"-simulate", "-hit-rate", "100", "-rate", "10", "-progress=false", "-w", wl, "example.com"}})
	if code != 143 {
		t.Fatalf("exit %d after SIGTERM, want 143", code)
	}
}

// TestE2ESIGHUPKeepsResults covers #571: a hangup (closed terminal, dropped
// SSH session) ends the run like SIGTERM, exiting 129 with the -o file
// committed and the resume state saved, instead of killing the process.
func TestE2ESIGHUPKeepsResults(t *testing.T) {
	var words strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&words, "w%d\n", i)
	}
	wl := writeFile(t, "wl.txt", words.String())
	dir := t.TempDir()
	out := filepath.Join(dir, "out.txt")
	state := filepath.Join(dir, "state.json")

	code, _ := runCLIUntilLines(t, 1, func() { _ = syscall.Kill(syscall.Getpid(), syscall.SIGHUP) }, runArgs{
		args: []string{"-simulate", "-hit-rate", "100", "-rate", "10", "-progress=false",
			"-o", out, "-state", state, "-w", wl, "example.com"}})
	if code != 129 {
		t.Fatalf("exit %d after SIGHUP, want 129", code)
	}
	if b, err := os.ReadFile(out); err != nil || len(b) == 0 {
		t.Errorf("-o file after SIGHUP: %q, %v; want the partial results", b, err)
	}
	if _, err := os.Stat(state); err != nil {
		t.Errorf("no resume state after SIGHUP: %v", err)
	}
}
