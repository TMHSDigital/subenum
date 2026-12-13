package output

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"unicode/utf8"
)

// File is an -o results file that is replaced atomically. Output goes to a
// temporary file in the target's directory and Close(true) renames it over the
// target, so a run that fails before any scan finishes (preflight, wildcard
// abort, Ctrl+C during preflight) leaves an existing results file unchanged
// (#52). A target that exists but is not a regular file, such as /dev/stdout
// or a named pipe, is written directly.
type File struct {
	*bufio.Writer
	path   string
	f      *os.File
	tmp    bool
	closed bool
}

// CreateFile opens path for writing results. An existing regular file keeps
// its permissions, and one that is read-only is refused at once; a new one gets 0666 less the process umask, as os.Create
// would, so a umask of 077 keeps results private (#119). A path that is a
// symlink is followed: the file it points at is replaced, or created when
// it does not exist yet, and the link kept.
func CreateFile(path string) (*File, error) {
	return createFile(path, true, 0o666)
}

// createFile is CreateFile; without follow, a symlink or other non-regular
// file at path is not opened but replaced by the new file, and what a link
// pointed at is left alone. newPerm is the mode a new file is created with,
// less the umask; an existing file keeps its own.
func createFile(path string, follow bool, newPerm os.FileMode) (*File, error) {
	stat := os.Lstat
	if follow {
		if resolved, err := filepath.EvalSymlinks(path); err == nil {
			path = resolved
		} else if errors.Is(err, fs.ErrNotExist) {
			// A link whose target does not exist yet: the target is
			// created, as os.Create would, and the link kept (#517).
			path = linkTarget(path)
		}
		stat = os.Stat
	}
	keep := os.FileMode(0)
	if fi, err := stat(path); err == nil && (follow || fi.Mode().IsRegular()) {
		if !fi.Mode().IsRegular() {
			// No O_TRUNC: truncating a device or pipe is meaningless, and
			// Windows rejects it on the NUL device with ERROR_INVALID_FUNCTION
			// (#208), which broke -o NUL.
			f, err := os.OpenFile(path, os.O_WRONLY, 0)
			if err != nil {
				return nil, err
			}
			return &File{Writer: bufio.NewWriter(f), path: path, f: f}, nil
		}
		keep = fi.Mode().Perm()
		// A file without the owner's write bit is refused now, on every OS,
		// as os.Create refused it before #52: Unix would replace it at the
		// end of the run, while Windows refuses to rename over a read-only
		// file only after the scan, and the kept temporary file was
		// read-only too (#601).
		if keep&0o200 == 0 {
			return nil, fmt.Errorf("%s is read-only; make it writable or name another file", path)
		}
	}
	// The temporary file is created with the target's mode, never wider:
	// a private target stays private while it is written. Chmod then
	// widens it back to that mode if the umask took more away.
	perm := newPerm
	if keep != 0 {
		perm = keep
	}
	f, err := createTemp(filepath.Dir(path), "."+tempBase(filepath.Base(path))+".", perm)
	if err != nil {
		return nil, err
	}
	if keep != 0 {
		_ = f.Chmod(keep) // best effort; Windows only honors the read-only bit
	}
	return &File{Writer: bufio.NewWriter(f), path: path, f: f, tmp: true}, nil
}

// linkTarget follows the symlinks at path to the file they name, which need
// not exist; a path that is not a symlink is returned as it is. A chain
// longer than any real one (a loop) gives path back unchanged.
func linkTarget(path string) string {
	p := path
	for range 40 {
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode()&os.ModeSymlink == 0 {
			return p
		}
		target, err := os.Readlink(p)
		if err != nil {
			return p
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(p), target)
		}
		p = target
	}
	return path
}

// WriteFile writes data to path the way CreateFile does: atomically, so a
// failed write leaves an existing file unchanged (#331).
func WriteFile(path string, data []byte) error {
	return writeFile(path, data, true, 0o666)
}

// WriteFileNoFollow is WriteFile for a file the user did not name: a symlink
// or other non-regular file at path is replaced, never written through.
func WriteFileNoFollow(path string, data []byte) error {
	return writeFile(path, data, false, 0o666)
}

// WriteFilePrivate is WriteFile for a file that can hold credentials, such
// as a resume state: a new file is created 0600, readable by its owner only,
// while an existing one keeps its mode. follow is as for WriteFile (true) or
// WriteFileNoFollow (false).
func WriteFilePrivate(path string, data []byte, follow bool) error {
	return writeFile(path, data, follow, 0o600)
}

func writeFile(path string, data []byte, follow bool, newPerm os.FileMode) error {
	f, err := createFile(path, follow, newPerm)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if cerr := f.Close(werr == nil); werr == nil {
		werr = cerr
	}
	return werr
}

// maxTempBase is how much of the target's name its temporary file's name
// carries: with the dots, the random part and ".tmp" it stays under the 255
// bytes most file systems allow, however long the target's own name is.
const maxTempBase = 200

// tempBase is base cut to maxTempBase bytes at a rune boundary. The random
// part of the temporary name keeps it unique, so a target whose name is
// near the file system's limit can still be written (#540).
func tempBase(base string) string {
	if len(base) <= maxTempBase {
		return base
	}
	cut := maxTempBase
	for cut > 0 && !utf8.RuneStart(base[cut]) {
		cut--
	}
	return base[:cut]
}

// createTemp is os.CreateTemp with mode perm (0666 for a new file), so the
// umask applies the way it does to os.Create; os.CreateTemp always creates
// 0600.
func createTemp(dir, prefix string, perm os.FileMode) (*os.File, error) {
	for range 100 {
		name := filepath.Join(dir, prefix+strconv.FormatUint(rand.Uint64(), 36)+".tmp")
		f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, perm) //nolint:gosec // the user names the output path
		if !errors.Is(err, fs.ErrExist) {
			return f, err
		}
	}
	return nil, fmt.Errorf("creating a temporary file in %s: too many collisions", dir)
}

// syncFile flushes f's data to disk; a test replaces it.
var syncFile = (*os.File).Sync

// SyncDir makes a rename in dir durable, best effort: a crash right after
// it cannot bring back the old name. Windows has no directory sync, and
// some file systems refuse one, so errors are ignored (#592).
func SyncDir(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	d, err := os.Open(dir) //nolint:gosec // the directory of a file being written
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// Close flushes and closes the file. With commit set, the temporary file
// replaces the target; otherwise it is discarded and the target is left as it
// was. The temporary file is synced to disk before the rename. A failed
// flush, sync or close also discards it rather than replacing a good
// file with a truncated one. When the complete temporary file cannot replace
// the target (the target is open in a program that locks it, or is a
// bind-mounted file), it is kept and the error names it, so the run's output
// is not lost (#499). Close returns the first error and is safe to call more
// than once.
func (f *File) Close(commit bool) error {
	if f.closed {
		return nil
	}
	f.closed = true
	err := f.Flush()
	if err == nil && f.tmp && commit {
		// The data must be on disk before the rename, or a crash soon after
		// it can leave the target empty on file systems that do not order
		// the two, losing the file this one replaces (#592).
		err = syncFile(f.f)
	}
	if cerr := f.f.Close(); err == nil {
		err = cerr
	}
	if !f.tmp {
		return err
	}
	if commit && err == nil {
		if err = os.Rename(f.f.Name(), f.path); err == nil {
			SyncDir(filepath.Dir(f.path))
			return nil
		}
		return fmt.Errorf("%w; the output is kept in %s", err, f.f.Name())
	}
	_ = os.Remove(f.f.Name())
	return err
}
