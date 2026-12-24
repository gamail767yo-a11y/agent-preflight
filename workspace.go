package preflight

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Worktree is an opaque local Git worktree identity. Neither its path nor
// filesystem identity is intended to be rendered or shared in reports.
type Worktree struct {
	root string
	info os.FileInfo
}

func (Worktree) String() string   { return "local worktree identity" }
func (Worktree) GoString() string { return "local worktree identity" }

var errWorkspace = errors.New("could not establish the local Git worktree")

const gitPathMaxBytes = 8192
const gitDiscoveryTimeout = 2500 * time.Millisecond

type cappedGitOutput struct {
	body     bytes.Buffer
	overflow bool
}

func (o *cappedGitOutput) Write(input []byte) (int, error) {
	remaining := gitPathMaxBytes - o.body.Len()
	if len(input) > remaining {
		o.overflow = true
		_, _ = o.body.Write(input[:remaining])
	} else {
		_, _ = o.body.Write(input)
	}
	return len(input), nil
}

func usablePath(path string) bool {
	return path != "" && !strings.ContainsAny(path, "\x00\r\n")
}

func canonicalDirectory(path string) (string, os.FileInfo, error) {
	if !usablePath(path) {
		return "", nil, errWorkspace
	}
	// Resolve symlinks before making a relative path absolute, so Clean/Abs
	// cannot erase a parent component which occurs after a symlink.
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || !usablePath(resolved) {
		return "", nil, errWorkspace
	}
	absolute, err := filepath.Abs(resolved)
	if err != nil || !usablePath(absolute) {
		return "", nil, errWorkspace
	}
	info, err := directoryIdentity(absolute)
	if err != nil || !info.IsDir() {
		return "", nil, errWorkspace
	}
	return absolute, info, nil
}

func pathContains(root, candidate string) bool {
	rel, err := filepath.Rel(root, candidate)
	return err == nil && !filepath.IsAbs(rel) &&
		rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func rootContains(root, candidate string, info os.FileInfo) bool {
	if pathContains(root, candidate) {
		return true
	}
	// On case-folding volumes, differently cased paths can name the same root
	// even when the lexical comparison has a different result. Check physical
	// directory identities on genuine ancestors, never string prefixes.
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		for current := candidate; ; {
			stat, err := directoryIdentity(current)
			if err != nil {
				return false
			}
			if os.SameFile(info, stat) {
				return true
			}
			parent := filepath.Dir(current)
			if parent == current {
				return false
			}
			current = parent
		}
	}
	return false
}

func discoveryEnv() []string {
	env := []string{
		"LC_ALL=C",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ALLOW_PROTOCOL=",
	}
	if runtime.GOOS == "windows" {
		env = append(env, "GIT_CONFIG_GLOBAL=NUL")
	} else {
		env = append(env, "GIT_CONFIG_GLOBAL=/dev/null")
	}
	for _, key := range []string{"PATH", "PATHEXT", "SYSTEMROOT", "WINDIR"} {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	return env
}

func decodeGitRoot(output string) (string, error) {
	// Accept exactly one newline-terminated path. Trim only the protocol
	// terminator, not legitimate leading or trailing spaces in a filename.
	if !strings.HasSuffix(output, "\n") {
		return "", errWorkspace
	}
	path := strings.TrimSuffix(output, "\n")
	if runtime.GOOS == "windows" {
		path = strings.TrimSuffix(path, "\r")
	}
	if !usablePath(path) || !filepath.IsAbs(path) {
		return "", errWorkspace
	}
	return path, nil
}

// ResolveWorktree obtains the top-level Git worktree of an existing explicit
// directory (which may be below its root). Git is used only for local metadata
// discovery, with no shell, inherited Git environment overrides, hooks or
// network fetch. A bare repository is not an application worktree.
func ResolveWorktree(directory string) (Worktree, error) {
	start, _, err := canonicalDirectory(directory)
	if err != nil {
		return Worktree{}, errWorkspace
	}
	ctx, cancel := context.WithTimeout(context.Background(), gitDiscoveryTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "git", "--no-pager", "--no-optional-locks",
		"-c", "core.fsmonitor=false", "-C", start, "rev-parse", "--show-toplevel")
	cmd.Dir = start
	cmd.WaitDelay = 250 * time.Millisecond
	cmd.Env = discoveryEnv()
	var stdout cappedGitOutput
	cmd.Stdout = &stdout
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil || stdout.overflow {
		return Worktree{}, errWorkspace
	}
	discovered, err := decodeGitRoot(stdout.body.String())
	if err != nil {
		return Worktree{}, errWorkspace
	}
	root, info, err := canonicalDirectory(discovered)
	if err != nil || !rootContains(root, start, info) {
		return Worktree{}, errWorkspace
	}
	return Worktree{root: root, info: info}, nil
}

func (w Worktree) stillExists() bool {
	if w.root == "" || w.info == nil {
		return false
	}
	now, err := directoryIdentity(w.root)
	return err == nil && now.IsDir() && os.SameFile(w.info, now)
}

// CompareWorktrees compares only positively identified, existing worktrees.
// A process cwd is evidence of a directory relationship, not proof of which
// files a process serves. An absent or non-Git cwd is unknown, not a mismatch.
func CompareWorktrees(project Worktree, listenerCWD string) (Status, string) {
	if !project.stillExists() {
		return StatusUnknown, "project_worktree_unknown"
	}
	if !usablePath(listenerCWD) || !filepath.IsAbs(listenerCWD) {
		return StatusUnknown, "listener_worktree_unknown"
	}
	listener, err := ResolveWorktree(listenerCWD)
	if err != nil || !listener.stillExists() {
		return StatusUnknown, "listener_worktree_unknown"
	}
	if !project.stillExists() {
		return StatusUnknown, "project_worktree_unknown"
	}
	if os.SameFile(project.info, listener.info) {
		return StatusMatch, "same_worktree"
	}
	return StatusDifferent, "different_worktree"
}
