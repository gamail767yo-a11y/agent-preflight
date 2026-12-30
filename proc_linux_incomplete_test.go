//go:build linux

package preflight

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestProcIncompleteSameUserFDScanRejectsKnownOwnerInEitherOrder(t *testing.T) {
	for _, tc := range []struct {
		name       string
		ownerIndex int
	}{
		{"owner_before_incomplete", 0},
		{"owner_after_incomplete", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			fakePid(t, root, 101, nil, root)
			fakePid(t, root, 102, nil, root)

			// findOwner enumerates the directory in filesystem order, not
			// sorted PID order. Assign roles from that actual order.
			fixture, err := os.Open(root)
			if err != nil {
				t.Fatal(err)
			}
			entries, err := fixture.Readdirnames(-1)
			fixture.Close()
			if err != nil || len(entries) != 2 {
				t.Fatalf("unexpected fixture enumeration: %v %v", entries, err)
			}

			owner := posPID(entries[tc.ownerIndex])
			incomplete := posPID(entries[1-tc.ownerIndex])
			if owner == 0 || incomplete == 0 || owner == incomplete {
				t.Fatalf("invalid fixture PID names: %v", entries)
			}
			ownerFD := filepath.Join(root, fmt.Sprint(owner), "fd", "0")
			if err := os.Symlink("socket:[100]", ownerFD); err != nil {
				t.Fatal(err)
			}
			selected := socketRow{uid: uint32(os.Geteuid()), inode: 100}
			if pid, why := findOwner(root, selected); pid != owner || why != "" {
				t.Fatalf("complete fixture must identify the owner: %d %s", pid, why)
			}

			// A regular file in place of fd produces a deterministic
			// enumeration error even when the test process runs as root.
			// It is deliberately not ENOENT (a disappearing PID).
			brokenFD := filepath.Join(root, fmt.Sprint(incomplete), "fd")
			if err := os.Remove(brokenFD); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(brokenFD, []byte("not a directory"), 0600); err != nil {
				t.Fatal(err)
			}
			if pid, why := findOwner(root, selected); pid != 0 || why != "listener_owner_unknown" {
				t.Fatalf("partial same-user scan must not return the known owner: %d %s", pid, why)
			}
		})
	}
}
