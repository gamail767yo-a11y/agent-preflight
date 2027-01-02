//go:build !windows

package preflight

import "os"

func directoryIdentity(path string) (os.FileInfo, error) {
	return os.Stat(path)
}
