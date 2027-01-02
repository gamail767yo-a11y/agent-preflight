//go:build !linux && (!darwin || !cgo || !preflight_darwin_preview)

package preflight

import (
	"path/filepath"
	"testing"
)

// Test the real public entry point on default unsupported native builds. Use
// only disposable local paths; never contact a genuine UNC host to test this.
func TestUnsupportedNativePlatformBeforeGitLookup(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir) // no Git executable is needed or should be invoked
	for _, project := range []string{dir, filepath.Join(dir, "missing")} {
		for _, address := range []string{IPv4Loopback, IPv6Loopback} {
			r := CheckAddress(project, address, 8080)
			if r.Status != StatusUnknown || r.Reason != "unsupported_platform" ||
				r.Address != address || r.Port != 8080 || r.ExitCode() != 2 {
				t.Fatalf("unsupported platform must precede project discovery: %#v", r)
			}
		}
	}
	for _, tc := range []struct {
		project string
		address string
		port    int
	}{
		{"", IPv4Loopback, 8080},
		{dir, IPv4Loopback, 0},
		{dir, IPv6Loopback, 65536},
		{dir, "localhost", 8080},
	} {
		r := CheckAddress(tc.project, tc.address, tc.port)
		if r.Status != StatusUnknown || r.Reason != "invalid_input" || r.ExitCode() != 2 {
			t.Fatalf("invalid input must precede platform dispatch: %#v", r)
		}
	}
}
