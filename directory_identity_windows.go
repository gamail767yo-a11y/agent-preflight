//go:build windows

package preflight

import (
	"os"
	"syscall"
)

// directoryIdentity captures metadata on an open handle. Windows os.Stat can
// defer file-ID retrieval until SameFile, at which point a replaced path may
// resolve to a different directory. Closing the handle after this observation
// leaves no retained open-directory handle in Worktree.
func directoryIdentity(path string) (os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, statErr := f.Stat()
	var id syscall.ByHandleFileInformation
	idErr := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &id)
	closeErr := f.Close()
	if statErr != nil || idErr != nil || closeErr != nil || !info.IsDir() ||
		!usableWindowsFileIndex(id.FileIndexHigh, id.FileIndexLow) {
		return nil, errWorkspace
	}
	return info, nil
}

// The Windows filesystem control-code specification reserves zero and all
// ones as invalid/unavailable file identifiers. Never compare such IDs.
func usableWindowsFileIndex(high, low uint32) bool {
	const allOnes = ^uint32(0)
	return (high != 0 || low != 0) && (high != allOnes || low != allOnes)
}
