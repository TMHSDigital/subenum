package output

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCreateFileRefusesReadOnly covers #601: a read-only target is refused
// when it is opened, on every OS, instead of failing the rename after the
// run on Windows; the target is unchanged and no temporary file is left.
// CheckOutputs refuses it before the run too.
func TestCreateFileRefusesReadOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.txt")
	if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o444); err != nil {
		t.Fatal(err)
	}
	// Windows cannot remove a read-only file, so TempDir's cleanup needs it
	// writable again.
	t.Cleanup(func() { _ = os.Chmod(path, 0o644) })

	f, err := CreateFile(path)
	if err == nil {
		_ = f.Close(false)
		t.Fatal("CreateFile opened a read-only file")
	}
	if !strings.Contains(err.Error(), "read-only") {
		t.Errorf("error %q does not say the file is read-only", err)
	}
	if err := WriteFile(path, []byte("new\n")); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Errorf("WriteFile: err = %v, want a read-only error", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("directory holds %d entries, want only the target", len(entries))
	}
	if data, _ := os.ReadFile(path); string(data) != "old\n" {
		t.Errorf("target changed to %q", data)
	}

	if err := CheckOutputs([]NamedFile{{Name: "-stats", Path: path}}); err == nil || !strings.Contains(err.Error(), "-stats") {
		t.Errorf("CheckOutputs: err = %v, want -stats named as read-only", err)
	}
	// -state is written only when a run stops early, so a stale read-only
	// one does not stop a run from starting.
	if err := CheckOutputs([]NamedFile{{Name: "-state", Path: path}}); err != nil {
		t.Errorf("CheckOutputs -state: %v", err)
	}
	writable := filepath.Join(dir, "writable.txt")
	if err := os.WriteFile(writable, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CheckOutputs([]NamedFile{{Name: "-o", Path: writable}, {Name: "-o", Path: filepath.Join(dir, "new.txt")}}); err != nil {
		t.Errorf("CheckOutputs on writable and new files: %v", err)
	}
}
