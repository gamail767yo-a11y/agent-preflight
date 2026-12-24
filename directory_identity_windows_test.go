//go:build windows

package preflight

import (
	"os"
	"path/filepath"
	"testing"
)

// Check identity before any SameFile call can accidentally prime a lazy
// path-backed FileInfo. Preserve the original directory at another name so
// its ID cannot simply be reused when the original path is recreated.
func TestWindowsDirectoryIdentityCapturedBeforeRename(t *testing.T) {
	parent := t.TempDir()
	old := filepath.Join(parent, "original directory")
	moved := filepath.Join(parent, "moved directory")
	if err := os.Mkdir(old, 0700); err != nil {
		t.Fatal(err)
	}
	observed, err := directoryIdentity(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(old, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(old, 0700); err != nil {
		t.Fatal(err)
	}
	replacement, err := directoryIdentity(old)
	if err != nil {
		t.Fatal(err)
	}
	relocated, err := directoryIdentity(moved)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(observed, replacement) {
		t.Fatal("replacement path must not rewrite the original identity")
	}
	if !os.SameFile(observed, relocated) {
		t.Fatal("renaming must preserve the identity of the original directory")
	}
	if same, err := directoryIdentity(moved); err != nil || !os.SameFile(relocated, same) {
		t.Fatal("unchanged directory must preserve identity")
	}
}

func TestWindowsDirectoryIdentityRejectsUnavailableOrNonDirectory(t *testing.T) {
	parent := t.TempDir()
	file := filepath.Join(parent, "regular file")
	if err := os.WriteFile(file, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{file, filepath.Join(parent, "missing")} {
		if info, err := directoryIdentity(p); err == nil || info != nil {
			t.Fatal("unexpected usable directory identity")
		}
	}
	const allOnes = ^uint32(0)
	if usableWindowsFileIndex(0, 0) || usableWindowsFileIndex(allOnes, allOnes) ||
		!usableWindowsFileIndex(0, 1) || !usableWindowsFileIndex(1, 0) {
		t.Fatal("incorrect unavailable index classification")
	}
}
