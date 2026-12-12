package output

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestFileCommitSyncsBeforeRename covers #592: the temporary file is synced
// to disk before it replaces the target, and a failed sync is a failed
// write, which leaves the target as it was.
func TestFileCommitSyncsBeforeRename(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "results.txt")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var synced []string
	syncErr := errors.New("sync failed")
	orig := syncFile
	t.Cleanup(func() { syncFile = orig })
	syncFile = func(f *os.File) error {
		// The target must still be the old file when the sync runs.
		if got, _ := os.ReadFile(path); string(got) != "old\n" {
			t.Errorf("target was %q when the temporary file was synced, want the old content", got)
		}
		synced = append(synced, f.Name())
		return syncErr
	}

	if err := WriteFile(path, []byte("new\n")); !errors.Is(err, syncErr) {
		t.Fatalf("WriteFile with a failing sync = %v, want the sync error", err)
	}
	// CreateFile resolves symlinks (macOS's /var, Windows short names), so
	// compare the temporary file's name, not its directory.
	if len(synced) != 1 || !strings.HasPrefix(filepath.Base(synced[0]), ".results.txt.") || !strings.HasSuffix(synced[0], ".tmp") {
		t.Fatalf("synced %v, want the one temporary file for results.txt", synced)
	}
	if got, _ := os.ReadFile(path); string(got) != "old\n" {
		t.Errorf("target after a failed sync = %q, want it unchanged", got)
	}
	noTempFiles(t, dir)

	syncFile = func(f *os.File) error { synced = append(synced, f.Name()); return nil }
	if err := WriteFile(path, []byte("new\n")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "new\n" || len(synced) != 2 {
		t.Errorf("target = %q after %d syncs, want new content after a second sync", got, len(synced))
	}

	// A discarded file is not synced.
	f, err := CreateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(false); err != nil {
		t.Fatal(err)
	}
	if len(synced) != 2 {
		t.Errorf("Close(false) synced the temporary file")
	}
	noTempFiles(t, dir)
}
