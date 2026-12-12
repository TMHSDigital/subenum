//go:build !unix

package cli

import "os"

// hangupSignals is empty where there is no SIGHUP: on Windows, closing the
// console arrives as SIGTERM (#571).
func hangupSignals() []os.Signal { return nil }
