//go:build unix

package output

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestTempFileOpensWithTargetMode checks that the temporary file that
// replaces an existing file is created with that file's mode, not with a
// wider one narrowed afterwards, so a private file stays private while it
// is written.
func TestTempFileOpensWithTargetMode(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	dir := t.TempDir()
	f, err := createTemp(dir, ".out.", 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("temporary file mode %o, want 0600 from the start", fi.Mode().Perm())
	}

	// A new file still gets 0666 less the umask, as os.Create gives.
	target := filepath.Join(dir, "new.txt")
	nf, err := CreateFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := nf.Close(true); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(target); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("new file: %v, %v; want 0644", fi.Mode().Perm(), err)
	}
}
