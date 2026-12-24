//go:build darwin && cgo && preflight_darwin_preview

package preflight

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDarwinPreviewFixture(t *testing.T) {
	if testing.Short() {
		t.Skip("native loopback integration disabled by -short")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatal("Git required for native preview fixtures")
	}
	fixture := buildNativeFixture(t)
	a := nativeFixtureListener(t, fixture.a, 0, nil)
	// Distinct checkouts in fixture, not named paths to unrelated processes.
	b := nativeFixtureListener(t, fixture.b, 0, nil)
	c := nativeFixtureListener(t, fixture.c, 0, nil)

	t.Run("main checkout and explicit project match", func(t *testing.T) {
		fixture.status(t, fixture.a, a.port, "match")
	})
	t.Run("linked checkout does not match owner in main despite shared Git common dir", func(t *testing.T) {
		fixture.status(t, fixture.b, a.port, "different")
	})
	t.Run("main checkout does not match owner in linked worktree", func(t *testing.T) {
		fixture.status(t, fixture.a, b.port, "different")
	})
	t.Run("linked checkout matches its own listener via its Git pointer file", func(t *testing.T) {
		fixture.status(t, fixture.b, b.port, "match")
	})
	t.Run("unrelated checkout does not match main repo listener", func(t *testing.T) {
		fixture.status(t, fixture.c, a.port, "different")
	})
	t.Run("unrelated repo matches its own process independently", func(t *testing.T) {
		fixture.status(t, fixture.c, c.port, "match")
	})
	t.Run("subdirectory process resolves to main worktree", func(t *testing.T) {
		deep := nativeFixtureListener(t, filepath.Join(fixture.a, "src", "assets"), 0, nil)
		fixture.status(t, fixture.a, deep.port, "match")
	})
	t.Run("subdirectory in linked worktree is not attributed to common metadata", func(t *testing.T) {
		deep := nativeFixtureListener(t, filepath.Join(fixture.b, "src", "assets"), 0, nil)
		fixture.status(t, fixture.b, deep.port, "match")
	})
	t.Run("relative project argument refers to the explicit checkout under cwd", func(t *testing.T) {
		fixture.status(t, "project", a.port, "match")
	})
	t.Run("ordinary symlink alias for the same project resolves to its physical checkout", func(t *testing.T) {
		alias := filepath.Join(t.TempDir(), "alias to checkout")
		if err := os.Symlink(fixture.a, alias); err != nil {
			t.Fatal(err)
		}
		fixture.status(t, alias, a.port, "match")
	})
	t.Run("same port switches worktrees after fixture A exits and B takes ownership", func(t *testing.T) {
		first := nativeFixtureListener(t, fixture.a, 0, nil)
		fixture.status(t, fixture.a, first.port, "match")
		first.stop(t)
		second := nativeFixtureListener(t, fixture.b, first.port, nil)
		if second.port != first.port {
			t.Fatalf("fixture did not reuse exact port: %d != %d", second.port, first.port)
		}
		fixture.status(t, fixture.a, second.port, "different")
	})
	t.Run("closed known fixture port becomes unknown, not a positive match", func(t *testing.T) {
		service := nativeFixtureListener(t, fixture.a, 0, nil)
		service.stop(t)
		fixture.status(t, fixture.a, service.port, "unknown")
	})
	t.Run("owner without Git metadata cannot prove a worktree match", func(t *testing.T) {
		service := nativeFixtureListener(t, fixture.nonRepo, 0, nil)
		if got := fixture.status(t, fixture.a, service.port, "unknown"); got.Reason != "listener_worktree_unknown" {
			t.Fatalf("unexpected outside-repo reason: %q", got.Reason)
		}
	})
	t.Run("requested existing directory without Git metadata remains unknown", func(t *testing.T) {
		if got := fixture.status(t, fixture.nonRepo, a.port, "unknown"); got.Reason != "project_unknown" {
			t.Fatalf("unexpected missing-project reason: %q", got.Reason)
		}
	})
	t.Run("missing checkout remains unknown and does not fall back to any workspace", func(t *testing.T) {
		fixture.status(t, filepath.Join(fixture.root, "not a real checkout"), a.port, "unknown")
	})
	t.Run("duplicate same-port owners stay unknown even when one is the expected project", func(t *testing.T) {
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		file, err := listener.File()
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		first := nativeFixtureListener(t, fixture.a, 0, file)
		second := nativeFixtureListener(t, fixture.b, 0, file)
		if first.port != second.port {
			t.Fatal("multiple-owner fixture did not share an exact endpoint")
		}
		_ = file.Close()
		_ = listener.Close()
		if got := fixture.status(t, fixture.a, first.port, "unknown"); got.Reason != "listener_ambiguous" {
			t.Fatalf("multiple same-port owners were not specifically detected: %q", got.Reason)
		}
	})
	t.Run("independent reuseport sockets at exact loopback are ambiguous", func(t *testing.T) {
		config := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
			var socketErr error
			err := c.Control(func(fd uintptr) {
				socketErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEPORT, 1)
			})
			if err != nil {
				return err
			}
			return socketErr
		}}
		listen := func(address string) *net.TCPListener {
			l, err := config.Listen(context.Background(), "tcp4", address)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = l.Close() })
			return l.(*net.TCPListener)
		}
		first := listen("127.0.0.1:0")
		port := first.Addr().(*net.TCPAddr).Port
		second := listen(net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		firstFile, err := first.File()
		if err != nil {
			t.Fatal(err)
		}
		defer firstFile.Close()
		secondFile, err := second.File()
		if err != nil {
			t.Fatal(err)
		}
		defer secondFile.Close()
		nativeFixtureListener(t, fixture.a, 0, firstFile)
		nativeFixtureListener(t, fixture.b, 0, secondFile)
		_ = firstFile.Close()
		_ = secondFile.Close()
		_ = first.Close()
		_ = second.Close()
		if got := fixture.status(t, fixture.a, port, "unknown"); got.Reason != "listener_ambiguous" {
			t.Fatalf("unexpected reuseport reason %q", got.Reason)
		}
	})
	t.Run("IPv4 wildcard is classified for explicit loopback", func(t *testing.T) {
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4zero})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		f, err := l.File()
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		child := nativeFixtureListener(t, fixture.a, 0, f)
		_ = f.Close()
		_ = l.Close()
		fixture.status(t, fixture.a, child.port, "match")
	})
	t.Run("IPv6 wildcard is conservatively unknown for IPv4", func(t *testing.T) {
		l, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6unspecified})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		f, err := l.File()
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		child := nativeFixtureListener(t, fixture.a, 0, f)
		_ = f.Close()
		_ = l.Close()
		if got := fixture.status(t, fixture.a, child.port, "unknown"); got.Reason != "listener_scope_unknown" {
			t.Fatalf("unexpected wildcard reason %q", got.Reason)
		}
		stdout, stderr, exit := fixture.raw(t, fixture.a, child.port, "json", "--address", "::1")
		var result nativeFixtureReport
		if exit != 0 || len(stderr) != 0 || json.Unmarshal(stdout, &result) != nil || result.Status != "match" {
			t.Fatalf("IPv6 wildcard failed %d %s %s", exit, stdout, stderr)
		}
	})
	t.Run("numeric foreign families are not accepted implicitly for exact loopback", func(t *testing.T) {
		listener, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Fatalf("independent IPv6 loopback fixture unavailable: %v", err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		fixture.status(t, fixture.a, listener.Addr().(*net.TCPAddr).Port, "unknown")
	})
	t.Run("JSON does not expose absolute project or repository path", func(t *testing.T) {
		stdout, stderr, code := fixture.raw(t, fixture.b, a.port, "json")
		if code != 1 || bytes.Contains(stdout, []byte(fixture.root)) || bytes.Contains(stderr, []byte(fixture.root)) {
			t.Fatalf("expected different and privacy-preserving report (%d): %s / %s", code, stdout, stderr)
		}
	})
	t.Run("default text mode returns meaningful status not raw Git metadata", func(t *testing.T) {
		stdout, stderr, code := fixture.raw(t, fixture.a, a.port, "")
		if code != 0 || len(stdout) == 0 || bytes.Contains(stdout, []byte(fixture.root)) {
			t.Fatalf("unexpected default text result (%d): %s / %s", code, stdout, stderr)
		}
	})
	t.Run("HTML report carries no real checkout path", func(t *testing.T) {
		stdout, stderr, code := fixture.raw(t, fixture.b, b.port, "html")
		if code != 0 || !bytes.HasPrefix(bytes.ToLower(stdout), []byte("<!doctype html>")) || bytes.Contains(stdout, []byte(fixture.root)) {
			t.Fatalf("unexpected HTML report (%d): %s / %s", code, stdout, stderr)
		}
	})
	t.Run("same port with different IPv4 and IPv6 worktree owners requires explicit address", func(t *testing.T) {
		listener, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback, Port: a.port})
		if err != nil {
			t.Fatalf("IPv6 loopback fixture unavailable: %v", err)
		}
		defer listener.Close()
		fd, err := listener.File()
		if err != nil {
			t.Fatal(err)
		}
		defer fd.Close()
		v6 := nativeFixtureListener(t, fixture.b, 0, fd)
		_ = fd.Close()
		_ = listener.Close()
		if v6.port != a.port {
			t.Fatal("fixture listeners should share the same numeric port")
		}
		fixture.status(t, fixture.a, a.port, "match") // default keeps the IPv4 listener.
		for _, tc := range []struct {
			project, status string
			exit            int
		}{
			{fixture.a, "different", 1}, {fixture.b, "match", 0},
		} {
			stdout, stderr, exit := fixture.raw(t, tc.project, a.port, "json", "--address", "::1")
			var report nativeFixtureReport
			if exit != tc.exit || len(stderr) != 0 || json.Unmarshal(stdout, &report) != nil ||
				report.Status != tc.status || report.Endpoint != net.JoinHostPort("::1", strconv.Itoa(a.port)) || report.EvidenceScope != passiveReportScope {
				t.Fatalf("unexpected IPv6 result; exit %d, report %s, stderr %s", exit, stdout, stderr)
			}
		}
		t.Logf("both exact loopback addresses on one numeric port: IPv4 match; IPv6 different for first worktree, match for second")
	})
	t.Run("single IPv6 report never quietly falls back to IPv4", func(t *testing.T) {
		s, _, exit := fixture.raw(t, fixture.a, a.port, "json", "--address", "::1")
		var report nativeFixtureReport
		if exit != 2 || json.Unmarshal(s, &report) != nil || report.Reason != "bsd_listener_not_observed" ||
			report.Endpoint != net.JoinHostPort("::1", strconv.Itoa(a.port)) || report.EvidenceScope != passiveReportScope {
			t.Fatalf("incorrect fallback or loss of selected endpoint: %d %s", exit, s)
		}
	})
	t.Run("hostname and non-loopback addressing are rejected instead of resolved", func(t *testing.T) {
		for _, address := range []string{"localhost", "192.0.2.1", "::", "::ffff:127.0.0.1"} {
			stdout, stderr, exit := fixture.raw(t, fixture.a, a.port, "json", "--address", address)
			if exit != 2 || len(stdout) != 0 || bytes.Contains(stderr, []byte(address)) {
				t.Fatalf("accepted or disclosed disallowed address in diagnostic")
			}
		}
	})
	t.Run("inspection leaves fixture checkout metadata and application files untouched", func(t *testing.T) {
		paths := []string{filepath.Join(fixture.a, "fixture.txt"), filepath.Join(fixture.a, ".git", "HEAD"), filepath.Join(fixture.a, ".git", "index"), filepath.Join(fixture.b, ".git")}
		type snapshot struct {
			bytes []byte
			mtime time.Time
			mode  os.FileMode
		}
		capture := func(p string) snapshot {
			t.Helper()
			metadata, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			return snapshot{data, metadata.ModTime(), metadata.Mode()}
		}
		before := make([]snapshot, len(paths))
		for index, name := range paths {
			before[index] = capture(name)
		}
		fixture.status(t, fixture.a, b.port, "different")
		fixture.status(t, fixture.a, a.port, "match")
		for index, name := range paths {
			after := capture(name)
			if !bytes.Equal(after.bytes, before[index].bytes) || after.mode != before[index].mode || !after.mtime.Equal(before[index].mtime) {
				t.Error("preflight modified a synthetic checkout file")
			}
		}
	})
}

// The C fixture compiles the same pure decoder in one translation unit and
// tests deliberately malformed ABI bytes; it never calls the live adapter.
func TestDarwinPreviewParser(t *testing.T) {
	checker := filepath.Join(t.TempDir(), "darwin-preview-parser")
	compiler, err := exec.LookPath("clang")
	if err != nil {
		t.Fatal("Clang is required to test the Darwin SDK parser")
	}
	output, err := exec.Command(compiler, "-o", checker, "fixtures/darwin_preview_parser_test.c").CombinedOutput()
	if err != nil {
		t.Fatalf("compile parser fixture: %v: %s", err, output)
	}
	output, err = exec.Command(checker).CombinedOutput()
	if err != nil {
		t.Fatalf("parser fixture: %v: %s", err, output)
	}
	if n := bytes.Count(output, []byte("PASS ")); n != 25 {
		t.Fatalf("expected 25 parser contract checks, got %d: %s", n, output)
	}
	t.Logf("%s", output)
}

// Only the explicitly tagged Darwin preview labels its BSD-specific evidence.
// The general Linux JSON shape and existing reason remain unchanged.
func TestDarwinPreviewEvidenceScope(t *testing.T) {
	for _, status := range []Status{StatusMatch, StatusDifferent, StatusUnknown} {
		report := renderObject(t, status, "bsd_listener_not_observed")
		if report["evidence_scope"] != "darwin_bsd_tcp_preview" {
			t.Fatalf("missing preview scope: %#v", report)
		}
		for _, format := range []string{"text", "html"} {
			rendered := renderString(t, status, "bsd_listener_not_observed", format)
			if !bytes.Contains([]byte(rendered), []byte("experimental Darwin BSD TCP evidence only")) {
				t.Fatalf("missing BSD-only explanation for %s", format)
			}
		}
	}
}

// Compile the same portable supplemental decoder as the native collector,
// without querying any socket table or assuming the private ABI succeeded.
func TestDarwinPreviewScopeParser(t *testing.T) {
	checker := filepath.Join(t.TempDir(), "darwin-scope-parser")
	compiler, err := exec.LookPath("clang")
	if err != nil {
		t.Fatal("Clang is required to test the Darwin supplemental parser")
	}
	output, err := exec.Command(compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-o", checker, "fixtures/darwin_scope_parser_test.c").CombinedOutput()
	if err != nil {
		t.Fatalf("compile supplemental parser fixture: %v: %s", err, output)
	}
	output, err = exec.Command(checker).CombinedOutput()
	if err != nil {
		t.Fatalf("supplemental parser fixture: %v: %s", err, output)
	}
	if n := bytes.Count(output, []byte("PASS ")); n != 119 {
		t.Fatalf("expected 119 supplemental contract checks, got %d: %s", n, output)
	}
	t.Logf("%s", output)
}

// This own listener verifies the actual Network.framework API path; it is
// not a claim that Network.framework selected the userland stack. Its
// transport may still be BSD. A scoped match or an honest unknown are
// permitted, but the unrelated worktree must never be reported as a match.
func TestDarwinPreviewNetworkFramework(t *testing.T) {
	if testing.Short() {
		t.Skip("native Network.framework integration disabled by -short")
	}
	fixture := buildNativeFixture(t)
	helper := filepath.Join(t.TempDir(), "own-nw-listener")
	compiler, err := exec.LookPath("clang")
	if err != nil {
		t.Fatal("Clang and Network.framework SDK required")
	}
	output, err := exec.Command(compiler, "-fblocks", "-framework", "Network", "-o", helper, "fixtures/darwin_network_framework_listener.c").CombinedOutput()
	if err != nil {
		t.Fatalf("compile Network.framework fixture: %v: %s", err, output)
	}
	cmd := exec.Command(helper)
	cmd.Dir = fixture.a
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = stdin.Close()
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Network.framework fixture exit: %v", err)
			}
		case <-time.After(5 * time.Second):
			// Only the test-owned child started above may be stopped.
			_ = cmd.Process.Kill()
			<-done
			t.Error("Network.framework fixture teardown timed out")
		}
	}()
	ready := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		ready <- line
	}()
	var port int
	select {
	case line := <-ready:
		port, err = strconv.Atoi(strings.TrimSpace(line))
		if err != nil || port < 1 || port > 65535 {
			t.Fatal("Network.framework listener did not report an ephemeral port")
		}
	case <-time.After(8 * time.Second):
		t.Fatal("Network.framework listener readiness timed out")
	}
	// Only the fixture verifies a handshake to the exact test-owned endpoint.
	// The Agent Preflight executable still remains passive.
	conn, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 3*time.Second)
	if err != nil {
		t.Fatalf("test-owned Network.framework handshake failed: %v", err)
	}
	_ = conn.Close()
	for _, tc := range []struct {
		project, candidate string
	}{{fixture.a, "match"}, {fixture.b, "different"}} {
		stdout, stderr, exit := fixture.raw(t, tc.project, port, "json")
		var report nativeFixtureReport
		if len(stderr) != 0 || json.Unmarshal(stdout, &report) != nil ||
			report.SchemaVersion != 1 || report.Reason == "" || report.EvidenceScope != passiveReportScope ||
			report.Endpoint != net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) {
			t.Fatalf("invalid scoped fixture report: %d %s", exit, stdout)
		}
		if report.Status == "unknown" {
			if exit != 2 || report.Reason == "no_listener" || report.Reason == "project_unknown" || report.Reason == "invalid_input" || report.Reason == "unsupported_platform" {
				t.Fatalf("unscoped absence or wrong unknown exit: %d %s", exit, stdout)
			}
		} else {
			wantExit := map[string]int{"match": 0, "different": 1}[tc.candidate]
			if report.Status != tc.candidate || exit != wantExit {
				t.Fatalf("incorrect worktree direction: %d %s", exit, stdout)
			}
		}
		t.Logf("Network.framework test-owned loopback: %s (BSD preview only)", report.Status)
	}
}

// This portable callback fixture validates the exact initial-pair retry
// policy, without depending on Darwin kernel scheduling or live sockets.
func TestDarwinPreviewInitialPairRetry(t *testing.T) {
	checker := filepath.Join(t.TempDir(), "darwin-initial-pair-retry")
	compiler, err := exec.LookPath("clang")
	if err != nil {
		t.Fatal("Clang is required to test the initial acquisition retry policy")
	}
	output, err := exec.Command(compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-o", checker, "fixtures/darwin_initial_pair_test.c").CombinedOutput()
	if err != nil {
		t.Fatalf("compile initial pair retry fixture: %v: %s", err, output)
	}
	output, err = exec.Command(checker).CombinedOutput()
	if err != nil {
		t.Fatalf("initial pair retry fixture: %v: %s", err, output)
	}
	if n := bytes.Count(output, []byte("PASS ")); n != 35 {
		t.Fatalf("expected 35 initial pair policy checks, got %d: %s", n, output)
	}
	t.Logf("%s", output)
}
