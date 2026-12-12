package output

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// NamedFile is a file a run writes or reads, with the flag or form field
// that names it, for the error that names both of a clashing pair.
type NamedFile struct {
	Name, Path string
}

// CheckOutputs returns an error when two of outputs name the same file: the
// one written last would replace the other (#378, #395). Shared by the CLI
// and the TUI (#576). It also refuses an existing file that is read-only,
// which CreateFile would refuse when the run writes it, before the scan
// rather than after it (#601). -state is left out: it is written only when
// a run stops early.
func CheckOutputs(outputs []NamedFile) error {
	for i, out := range outputs {
		if out.Name != "-state" && readOnly(out.Path) {
			return fmt.Errorf("%s %s is read-only; make it writable or name another file", out.Name, out.Path)
		}
		for _, prev := range outputs[:i] {
			if SamePath(prev.Path, out.Path) {
				return fmt.Errorf("%s %s and %s %s name the same file; give each its own", prev.Name, prev.Path, out.Name, out.Path)
			}
		}
	}
	return nil
}

// readOnly reports whether path is an existing regular file without the
// owner's write bit, which CreateFile refuses.
func readOnly(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o200 == 0
}

// CheckInputs returns an error when one of outputs names a file of inputs,
// which the run reads: the results would replace it when the run ends
// (#539). Empty input paths and standard input ("-") are skipped. Shared by
// the CLI and the TUI (#576).
func CheckInputs(outputs, inputs []NamedFile) error {
	for _, in := range inputs {
		if in.Path == "" || in.Path == "-" {
			continue
		}
		for _, out := range outputs {
			if SamePath(out.Path, in.Path) {
				return fmt.Errorf("%s %s and %s %s name the same file; the results would replace the input, so give the output its own file", out.Name, out.Path, in.Name, in.Path)
			}
		}
	}
	return nil
}

// SamePath reports whether a and b name one file, however each is spelled
// (x and ./x, a relative and an absolute path, another case on Windows), so
// a -diff baseline that is also an -o file is recognised (#342).
func SamePath(a, b string) bool {
	if a == b {
		return true
	}
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	if errA == nil && errB == nil {
		return os.SameFile(ia, ib)
	}
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	if errA != nil || errB != nil {
		return false
	}
	// Files that do not exist yet: Windows and macOS file systems ignore
	// case by default (#378).
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(absA, absB)
	}
	return absA == absB
}
