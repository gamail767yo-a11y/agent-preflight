package preflight

import (
	"errors"
	"testing"
)

var fixtureOwner = listenerObservation{pid: 10, uid: 42, inode: 505, start: 123, cwd: "/synthetic/worktree"}

func fixtureResolve(string) (Worktree, error)        { return Worktree{}, nil }
func fixtureMatch(Worktree, string) (Status, string) { return StatusMatch, "not part of output" }

func TestCheckClassifiesVerifiedWorktrees(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status Status
		reason string
		code   int
	}{
		{"same", StatusMatch, "same_worktree", 0},
		{"different", StatusDifferent, "different_worktree", 1},
		{"unknown", StatusUnknown, "listener_worktree_unknown", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := checkWith("/project", 8080, fixtureResolve, func(Worktree, string) (Status, string) {
				return tc.status, "not part of output"
			}, func(int) (listenerObservation, string) { return fixtureOwner, "" })
			if r.Status != tc.status || r.Reason != tc.reason || r.ExitCode() != tc.code {
				t.Fatalf("bad fixture result: %#v", r)
			}
		})
	}
}

func TestCheckDoesNotProbeForAnInvalidProject(t *testing.T) {
	res := checkWith("/project", 8080, func(string) (Worktree, error) {
		return Worktree{}, errors.New("not public")
	}, fixtureMatch, func(int) (listenerObservation, string) {
		t.Fatal("must not probe")
		return listenerObservation{}, ""
	})
	if res.Reason != "project_unknown" || res.ExitCode() != 2 {
		t.Fatalf("bad fixture result: %#v", res)
	}
}

func TestCheckDoesNotProbeInvalidPorts(t *testing.T) {
	for _, p := range []int{0, -1, 65536} {
		r := checkWith("/project", p, fixtureResolve, fixtureMatch, func(int) (listenerObservation, string) {
			t.Fatal("must not probe")
			return listenerObservation{}, ""
		})
		if r.Reason != "invalid_input" {
			t.Fatal(r)
		}
	}
}

func TestCheckRejectsAllIdentityChangesDuringObservedRace(t *testing.T) {
	tests := []struct {
		label string
		edit  func(*listenerObservation)
	}{
		{"new PID", func(o *listenerObservation) { o.pid++ }},
		{"same PID new start time", func(o *listenerObservation) { o.start++ }},
		{"different inode", func(o *listenerObservation) { o.inode++ }},
		{"different supplemental socket generation", func(o *listenerObservation) { o.scopeGeneration++ }},
		{"uid change", func(o *listenerObservation) { o.uid++ }},
		{"cwd change", func(o *listenerObservation) { o.cwd += "-moved" }},
	}
	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			seen := 0
			r := checkWith("/project", 8080, fixtureResolve, fixtureMatch, func(p int) (listenerObservation, string) {
				if p != 8080 {
					t.Fatal("non-requested port accessed")
				}
				seen++
				obs := fixtureOwner
				if seen == 2 {
					tt.edit(&obs)
				}
				return obs, ""
			})
			if r.Reason != "listener_changed" || r.ExitCode() != 2 || seen != 2 {
				t.Fatalf("unreliable positive: %#v", r)
			}
		})
	}
}

func TestCheckDoesNotKeepEarlierMatchIfSecondObservationFails(t *testing.T) {
	seen := 0
	r := checkWith("/project", 8080, fixtureResolve, fixtureMatch, func(int) (listenerObservation, string) {
		seen++
		if seen == 2 {
			return listenerObservation{}, "listener_owner_unknown"
		}
		return fixtureOwner, ""
	})
	if r.Reason != "listener_changed" || r.ExitCode() != 2 {
		t.Fatalf("unreliable positive: %#v", r)
	}
}

func TestCheckDoesNotCompareAnUnprovenOwner(t *testing.T) {
	r := checkWith("/project", 8080, fixtureResolve, func(Worktree, string) (Status, string) {
		t.Fatal("must not compare")
		return StatusMatch, ""
	}, func(int) (listenerObservation, string) {
		return listenerObservation{cwd: "/unproven"}, ""
	})
	if r.Reason != "listener_owner_unknown" {
		t.Fatalf("bad incompleteness result: %#v", r)
	}
}

func TestUnsupportedPlatformSkipsProjectAndListener(t *testing.T) {
	for _, tc := range []struct {
		name    string
		project string
		port    int
		reason  string
	}{
		{"valid", "/not-inspected", 8080, "unsupported_platform"},
		{"network-like path", `\\server\share\not-inspected`, 8080, "unsupported_platform"},
		{"empty project", "", 8080, "invalid_input"},
		{"invalid port", "/not-inspected", 0, "invalid_input"},
		{"negative port", "/not-inspected", -1, "invalid_input"},
		{"oversize port", "/not-inspected", 65536, "invalid_input"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := checkPlatformWith(tc.project, tc.port, false, func(string) (Worktree, error) {
				t.Fatal("must not resolve a path or run Git on an unsupported platform")
				return Worktree{}, nil
			}, func(Worktree, string) (Status, string) {
				t.Fatal("must not compare worktrees on an unsupported platform")
				return StatusUnknown, ""
			}, func(int) (listenerObservation, string) {
				t.Fatal("must not inspect or connect to a listener on an unsupported platform")
				return listenerObservation{}, ""
			})
			if r.Status != StatusUnknown || r.Reason != tc.reason || r.Port != tc.port || r.ExitCode() != 2 {
				t.Fatalf("unexpected result: %#v", r)
			}
		})
	}
}

func TestSupportedPlatformKeepsLegacyCheck(t *testing.T) {
	calls := ""
	r := checkPlatformWith("/expected", 8080, true, func(path string) (Worktree, error) {
		if path != "/expected" {
			t.Fatal("incorrect project")
		}
		calls += "resolve;"
		return Worktree{}, nil
	}, func(Worktree, string) (Status, string) {
		calls += "compare;"
		return StatusMatch, "ignored"
	}, func(port int) (listenerObservation, string) {
		if port != 8080 {
			t.Fatal("incorrect port")
		}
		calls += "probe;"
		return fixtureOwner, ""
	})
	if calls != "resolve;probe;compare;probe;" || r.Status != StatusMatch || r.Reason != "same_worktree" || r.ExitCode() != 0 {
		t.Fatalf("legacy check changed: %#v, order %s", r, calls)
	}
}
