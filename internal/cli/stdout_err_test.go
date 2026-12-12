package cli

import (
	"bytes"
	"errors"
	"strings"
	"syscall"
	"testing"
)

// failingStdout stands in for a redirected stdout whose writes fail, such as
// `> results.txt` on a full disk.
type failingStdout struct{ err error }

func (w failingStdout) Write([]byte) (int, error) { return 0, w.err }

// A stdout write error fails the run instead of exiting 0 with the results
// lost (#565); a broken pipe, the reader going away, does not.
func TestStdoutWriteErrorFailsRun(t *testing.T) {
	wl := writeFile(t, "words.txt", e2eWords)
	for _, format := range []string{"text", "json", "jsonl", "csv"} {
		for _, tc := range []struct {
			name string
			err  error
			want int
		}{
			{"disk full", errors.New("no space left on device"), exitFailure},
			{"broken pipe", syscall.EPIPE, exitOK},
		} {
			t.Run(format+"/"+tc.name, func(t *testing.T) {
				var stderr bytes.Buffer
				code := runWith(runArgs{
					args:   []string{"-simulate", "-hit-rate", "100", "-progress=false", "-format", format, "-w", wl, "example.com"},
					stdin:  strings.NewReader(""),
					stdout: failingStdout{tc.err},
					stderr: &stderr,
				})
				if code != tc.want {
					t.Fatalf("exit code = %d, want %d; stderr:\n%s", code, tc.want, stderr.String())
				}
				hasMsg := strings.Contains(stderr.String(), "Error: writing results to standard output: no space left on device")
				if hasMsg != (tc.want == exitFailure) {
					t.Errorf("stderr reports the stdout error = %v, want %v; stderr:\n%s", hasMsg, tc.want == exitFailure, stderr.String())
				}
			})
		}
	}
}
