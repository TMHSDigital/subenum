//go:build unix

package cli

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestResumeStateFileMode checks that a new resume state file is readable by
// its owner only, as the TUI's last.json is: it holds the command line, its
// resolvers and the results so far. An existing file keeps its mode, and the
// default file name is covered as well as one given with -state.
func TestResumeStateFileMode(t *testing.T) {
	// Umask is process-wide: not parallel.
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	st := resumeState{Version: resumeStateVersion, Args: []string{"example.com"}}

	dir := t.TempDir()
	named := filepath.Join(dir, "state.json")
	if err := writeResumeState(named, st); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(named); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("new -state file: mode %v, %v; want 0600", fi.Mode().Perm(), err)
	}

	t.Chdir(dir)
	if err := writeResumeState(defaultStateFile, st); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(defaultStateFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("new %s: mode %v, %v; want 0600", defaultStateFile, fi.Mode().Perm(), err)
	}

	kept := filepath.Join(dir, "kept.json")
	if err := os.WriteFile(kept, []byte("{}"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(kept, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := writeResumeState(kept, st); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(kept); err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("existing -state file: mode %v, %v; want its 0640 kept", fi.Mode().Perm(), err)
	}
}
