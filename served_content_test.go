package preflight

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	servedMarkerFile = "synthetic-content.txt"
	servedMarkerA    = "checkout-A-dummy\n"
	servedMarkerB    = "checkout-B-dummy\n"
)

// This HTTP child exists only in the test binary. Its working directory and
// explicit document directory intentionally differ. Only the fixed dummy file
// can be served; there is no directory listing or arbitrary path lookup.
func init() {
	if len(os.Args) != 3 || os.Args[1] != "--fixture-served-content" {
		return
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(3)
	}
	docroot := os.Args[2]
	server := &http.Server{
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       3 * time.Second,
		WriteTimeout:      3 * time.Second,
		IdleTimeout:       3 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/"+servedMarkerFile {
				http.NotFound(w, r)
				return
			}
			marker, err := os.ReadFile(filepath.Join(docroot, servedMarkerFile))
			if err != nil {
				http.Error(w, "fixture marker unavailable", http.StatusInternalServerError)
				return
			}
			_, _ = w.Write(marker)
		}),
	}
	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
	}()
	fmt.Fprintln(os.Stdout, listener.Addr().(*net.TCPAddr).Port)
	_, _ = io.Copy(io.Discard, os.Stdin)
	_ = server.Close()
	os.Exit(0)
}

func startServedContentFixture(t *testing.T, cwd, docroot string) *ownedNativeListener {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(executable, "--fixture-served-content", docroot)
	cmd.Dir = cwd
	cmd.Env = []string{"LC_ALL=C"}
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
	ready := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		ready <- line
	}()
	select {
	case value := <-ready:
		result.port, err = strconv.Atoi(strings.TrimSpace(value))
		if err != nil || result.port < 1 || result.port > 65535 {
			result.stop(t)
			t.Fatalf("HTTP fixture did not start: %s", stderr.String())
		}
	case <-time.After(4 * time.Second):
		t.Fatal("HTTP fixture did not announce its loopback port")
	}
	return result
}

func TestServedContentFixture(t *testing.T) {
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
	for path, marker := range map[string]string{
		fixture.a: servedMarkerA,
		fixture.b: servedMarkerB,
	} {
		if err := os.WriteFile(filepath.Join(path, servedMarkerFile), []byte(marker), 0600); err != nil {
			t.Fatal(err)
		}
	}
	child := startServedContentFixture(t, fixture.a, fixture.b)
	fixture.status(t, fixture.a, child.port, "match")
	fixture.status(t, fixture.b, child.port, "different")

	// This independent GET is only part of the fixture, NOT the public CLI.
	// No proxy, redirect, hostname resolution, or external URL is used.
	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	url := "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(child.port)) + "/" + servedMarkerFile
	response, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	marker, err := io.ReadAll(io.LimitReader(response.Body, 64))
	if err != nil || response.StatusCode != http.StatusOK || string(marker) != servedMarkerB {
		t.Fatalf("fixture HTTP evidence: status=%d marker=%q err=%v", response.StatusCode, marker, err)
	}
	t.Log("checkout A match/exit 0; checkout B different/exit 1; fixture-only HTTP GET returned checkout B dummy marker")
}
