//go:build unix

package cli

import (
	"os"
	"os/signal"
	"syscall"
)

// hangupSignals is SIGHUP, which a closed terminal or a dropped SSH session
// sends, so that a hangup keeps partial results and the resume state like
// SIGTERM does (#571). It is left alone when it was ignored at startup, so
// nohup keeps working.
func hangupSignals() []os.Signal {
	if signal.Ignored(syscall.SIGHUP) {
		return nil
	}
	return []os.Signal{syscall.SIGHUP}
}
