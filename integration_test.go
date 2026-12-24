package preflight

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// This entry point exists only in the test binary. No application or user
// process is launched or stopped. Keeping stdin open keeps this synthetic child.
func init() {
	if len(os.Args) != 3 || os.Args[1] != "--fixture-owned-loopback" {
		return
	}
	var listener net.Listener
	var err error
	if os.Args[2] == "inherited" {
		file := os.NewFile(3, "inherited-fixture-listener")
		listener, err = net.FileListener(file)
		_ = file.Close()
	} else {
		listener, err = net.Listen("tcp4", "127.0.0.1:"+os.Args[2])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(3)
	}
	fmt.Fprintln(os.Stdout, listener.Addr().(*net.TCPAddr).Port)
	// No Accept ever occurs. The preflight should be passive, not issue requests.
	_, _ = io.Copy(io.Discard, os.Stdin)
	_ = listener.Close()
	os.Exit(0)
}

type ownedNativeListener struct {
	port  int
	stdin io.WriteCloser
	cmd   *exec.Cmd
	dead  bool
}

func (l *ownedNativeListener) stop(t *testing.T) {
	t.Helper()
	if l.dead {
		return
	}
	l.dead = true
	_ = l.stdin.Close()
	finished := make(chan error, 1)
	go func() { finished <- l.cmd.Wait() }()
	select {
	case err := <-finished:
		if err != nil {
			t.Errorf("fixture listener teardown: %v", err)
		}
	case <-time.After(4 * time.Second):
		// This is the child this test itself started; there is no external PID input.
		_ = l.cmd.Process.Kill()
		<-finished
		t.Error("fixture child did not exit after its private pipe was closed")
	}
}

func nativeFixtureListener(t *testing.T, workingDir string, port int, inherited *os.File) *ownedNativeListener {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	operand := strconv.Itoa(port)
	if inherited != nil {
		operand = "inherited"
	}
	cmd := exec.Command(executable, "--fixture-owned-loopback", operand)
	cmd.Dir = workingDir
	// No user variables are needed by the fixture listener.
	cmd.Env = []string{"LC_ALL=C"}
	if inherited != nil {
		cmd.ExtraFiles = []*os.File{inherited}
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	result := &ownedNativeListener{stdin: stdin, cmd: cmd}
	t.Cleanup(func() { result.stop(t) })
	start := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		start <- line
	}()
	select {
	case value := <-start:
		result.port, err = strconv.Atoi(strings.TrimSpace(value))
		if err != nil || result.port < 1 || result.port > 65535 {
			result.stop(t)
			t.Fatalf("fixture listener could not start: %s", stderr.String())
		}
	case <-time.After(4 * time.Second):
		t.Fatal("fixture listener did not announce its loopback port")
	}
	return result
}

type nativeFixtureReport struct {
	SchemaVersion int    `json:"schema_version"`
	Status        string `json:"status"`
	Reason        string `json:"reason"`
	Endpoint      string `json:"endpoint"`
	EvidenceScope string `json:"evidence_scope,omitempty"`
}

type nativeFixtureCLI struct {
	binary, root, a, b, c, nonRepo string
}

// Enabled only by the diagnostic rerun after a normal native CI failure.
// Protect the ordinary CLI stderr contract: only exact scalar diagnostic
// lines from the explicitly instrumented test build are logged separately.
// The normal runs never strip stderr and never compile diagnostic output.
var scopeDiagnosticLine = regexp.MustCompile(`^AP_SCOPE_DIAG [a-z0-9_]+ [0-9]+ [0-9]+ [0-9]+ -?[0-9]+$`)

func (fixture nativeFixtureCLI) raw(t *testing.T, project string, port int, format string, extra ...string) ([]byte, []byte, int) {
	t.Helper()
	args := []string{"--project", project, "--port", strconv.Itoa(port)}
	if format != "" {
		args = append(args, "--format", format)
	}
	args = append(args, extra...)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, fixture.binary, args...)
	cmd.Dir = fixture.root
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LC_ALL=C", "HOME=" + filepath.Join(fixture.root, "home")}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.Output()
	stderrBytes := stderr.Bytes()
	if os.Getenv("AP_SCOPE_DIAGNOSTIC_TEST") == "1" {
		var ordinary bytes.Buffer
		for _, line := range bytes.SplitAfter(stderrBytes, []byte{'\n'}) {
			if scopeDiagnosticLine.Match(bytes.TrimSuffix(line, []byte{'\n'})) {
				t.Logf("%s", bytes.TrimSpace(line))
			} else {
				ordinary.Write(line)
			}
		}
		stderrBytes = ordinary.Bytes()
	}
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			return stdout, stderrBytes, exit.ExitCode()
		}
		t.Fatalf("execute public CLI: %v (%s)", err, stderrBytes)
	}
	return stdout, stderrBytes, 0
}

func (fixture nativeFixtureCLI) status(t *testing.T, project string, listenerPort int, want string) nativeFixtureReport {
	t.Helper()
	stdout, stderr, exit := fixture.raw(t, project, listenerPort, "json")
	wantExit := map[string]int{"match": 0, "different": 1, "unknown": 2}[want]
	if exit != wantExit {
		t.Fatalf("wanted %s/exit %d, got %d; stdout=%s stderr=%s", want, wantExit, exit, stdout, stderr)
	}
	var result nativeFixtureReport
	if err := json.Unmarshal(stdout, &result); err != nil {
		t.Fatalf("parse CLI report: %v (%s; %s)", err, stdout, stderr)
	}
	endpoint := net.JoinHostPort("127.0.0.1", strconv.Itoa(listenerPort))
	if result.SchemaVersion != 1 || result.Status != want || result.Endpoint != endpoint || result.Reason == "" || result.EvidenceScope != passiveReportScope {
		t.Fatalf("unexpected CLI report: %+v; wanted status=%s endpoint=%s", result, want, endpoint)
	}
	if reason, known := map[string]string{"match": "same_worktree", "different": "different_worktree"}[want]; known && result.Reason != reason {
		t.Fatalf("wrong reason %q, wanted %q", result.Reason, reason)
	}
	return result
}

func buildNativeFixture(t *testing.T) nativeFixtureCLI {
	t.Helper()
	private := t.TempDir()
	root := filepath.Join(private, "sandbox with spaces")
	shell := exec.Command("sh", "fixtures/create.sh", root)
	created, err := shell.CombinedOutput()
	if err != nil {
		t.Fatalf("prepare synthetic Git view: %v; %s", err, created)
	}
	root = strings.TrimSpace(string(created))
	binary := filepath.Join(private, "agent-preflight")
	if consumer, provided := os.LookupEnv("AGENT_PREFLIGHT_TEST_CONSUMER"); provided {
		// CI alone explicitly selects the already-extracted, checksum-verified
		// executable for a second complete fixture run. Ordinary tests continue
		// to build the source. An invalid override never falls back silently.
		if !filepath.IsAbs(consumer) {
			t.Fatal("consumer fixture requires an absolute executable path")
		}
		info, err := os.Stat(consumer)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
			t.Fatal("consumer fixture requires an absolute executable path")
		}
		binary = consumer
		t.Log("Testing the extracted release consumer executable")
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		build := exec.CommandContext(ctx, filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-buildvcs=false", "-o", binary, "./cmd/agent-preflight")
		build.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off", "GOTOOLCHAIN=local")
		log, err := build.CombinedOutput()
		if err != nil {
			t.Fatalf("build the public CLI: %v; %s", err, log)
		}
	}
	return nativeFixtureCLI{binary: binary, root: root, a: filepath.Join(root, "project"), b: filepath.Join(root, "project-linked"), c: filepath.Join(root, "unrelated"), nonRepo: filepath.Join(root, "no-repository")}
}

func TestNativeFixture(t *testing.T) {
	if testing.Short() {
		t.Skip("native loopback integration disabled by -short")
	}
	if runtime.GOOS != "linux" {
		t.Skip("native same-user ownership adapter is Linux only")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("local Git is needed to build test-owned worktrees")
	}
	if _, err := os.Lstat("/proc/self/cwd"); err != nil {
		t.Skip("procfs is not available in this environment")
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
	t.Run("numeric foreign families are not accepted implicitly for exact loopback", func(t *testing.T) {
		listener, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Skip("independent IPv6 loopback fixture not available")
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
			t.Skip("IPv6 loopback unavailable for this fixture")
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
				report.Status != tc.status || report.Endpoint != net.JoinHostPort("::1", strconv.Itoa(a.port)) {
				t.Fatalf("unexpected IPv6 result; exit %d, report %s, stderr %s", exit, stdout, stderr)
			}
		}
		t.Logf("both exact loopback addresses on one numeric port: IPv4 match; IPv6 different for first worktree, match for second")
	})
	t.Run("single IPv6 report never quietly falls back to IPv4", func(t *testing.T) {
		s, _, exit := fixture.raw(t, fixture.a, a.port, "json", "--address", "::1")
		var report nativeFixtureReport
		if exit != 2 || json.Unmarshal(s, &report) != nil || report.Reason != "no_listener" ||
			report.Endpoint != net.JoinHostPort("::1", strconv.Itoa(a.port)) {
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
