package preflight

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func setupGit(t *testing.T, directory string, args ...string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("real Git integration requires a local Git executable")
	}
	call := []string{"--no-pager", "-c", "core.hooksPath=" + t.TempDir(),
		"-c", "user.name=Workspace Fixture", "-c", "user.email=fixture@example.invalid", "-C", directory}
	call = append(call, args...)
	cmd := exec.Command("git", call...)
	cmd.Env = discoveryEnv()
	body, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("synthetic Git setup failed: %v: %s", err, body)
	}
	return string(body)
}

func fixtureRepo(t *testing.T, parent, name string) string {
	t.Helper()
	root := filepath.Join(parent, name)
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	setupGit(t, root, "init", "-q", "--initial-branch=main", "--template="+t.TempDir())
	return root
}

func resolved(t *testing.T, directory string) Worktree {
	t.Helper()
	w, err := ResolveWorktree(directory)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func checkRelation(t *testing.T, expected Worktree, candidate string, want Status, reason string) {
	t.Helper()
	got, detail := CompareWorktrees(expected, candidate)
	if got != want || detail != reason {
		t.Fatalf("got (%v,%q), want (%v,%q)", got, detail, want, reason)
	}
}

func TestPathContainmentAllowsEqualAndRealComponentDescendant(t *testing.T) {
	root := t.TempDir()
	if !pathContains(root, root) || !pathContains(root, filepath.Join(root, "apps", "web")) {
		t.Fatal("valid component containment rejected")
	}
}

func TestPathContainmentRejectsPrefixSiblingsAndParents(t *testing.T) {
	root := filepath.Join(t.TempDir(), "app")
	for _, wrong := range []string{root + "-next", root + "2", filepath.Dir(root)} {
		if pathContains(root, wrong) {
			t.Fatal("string prefix or parent was treated as a descendant")
		}
	}
}

func TestPathContainmentResolvesParentComponentsBeforeTesting(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "one")
	sibling := root + string(filepath.Separator) + ".." + string(filepath.Separator) + "two"
	if pathContains(root, sibling) {
		t.Fatal("parent traversal was treated as below the starting directory")
	}
}

func TestGitRootDecoderPreservesValidPathWhitespace(t *testing.T) {
	want := filepath.Join(t.TempDir(), " repo with trailing space ")
	got, err := decodeGitRoot(want + "\n")
	if err != nil || got != want {
		t.Fatalf("unexpected decoded storage path: %q (%v)", got, err)
	}
}

func TestGitRootDecoderRejectsNonAbsoluteAndMissingTerminator(t *testing.T) {
	for _, input := range []string{"relative\n", "", t.TempDir(), "\n"} {
		if _, err := decodeGitRoot(input); !errors.Is(err, errWorkspace) {
			t.Fatalf("unexpected decoder result: %v", err)
		}
	}
}

func TestGitRootDecoderRejectsMultilineOutputAndUntrustedControl(t *testing.T) {
	root := t.TempDir()
	for _, input := range []string{root + "\n" + root + "\n", root + "\x00\n"} {
		if _, err := decodeGitRoot(input); !errors.Is(err, errWorkspace) {
			t.Fatalf("unexpected decoder result: %v", err)
		}
	}
}

func TestGitOutputBufferRetainsABoundedPrefix(t *testing.T) {
	var out cappedGitOutput
	first := []byte(strings.Repeat("x", gitPathMaxBytes-1))
	if got, err := out.Write(first); got != len(first) || err != nil || out.overflow {
		t.Fatal("bounded first write failed")
	}
	if got, err := out.Write([]byte("yz")); got != 2 || err != nil {
		t.Fatal("second write failed")
	}
	if out.body.Len() != gitPathMaxBytes || !out.overflow || !strings.HasSuffix(out.body.String(), "y") {
		t.Fatal("output limit or overflow marker not enforced")
	}
}

func TestWorkspaceDisclosureThroughDefaultSerializationIsImpossible(t *testing.T) {
	root := fixtureRepo(t, t.TempDir(), "private-synthetic-canary")
	w := resolved(t, root)
	for _, mode := range []string{"%v", "%+v", "%#v"} {
		if strings.Contains(fmt.Sprintf(mode, w), "private-synthetic-canary") {
			t.Fatal("private worktree path escaped through formatting")
		}
	}
}

func TestResolvingNestedPackageFindsItsOwnWorktreeRoot(t *testing.T) {
	root := fixtureRepo(t, t.TempDir(), "repo")
	nested := filepath.Join(root, "packages", "web")
	if err := os.MkdirAll(nested, 0700); err != nil {
		t.Fatal(err)
	}
	checkRelation(t, resolved(t, root), nested, StatusMatch, "same_worktree")
}

func TestSameNamedRepositoriesInSeparateFoldersDiffer(t *testing.T) {
	first := fixtureRepo(t, t.TempDir(), "app")
	second := fixtureRepo(t, t.TempDir(), "app")
	checkRelation(t, resolved(t, first), second, StatusDifferent, "different_worktree")
}

func TestPrefixSimilarRepositoriesAreDifferentThroughPublicComparison(t *testing.T) {
	parent := t.TempDir()
	first := fixtureRepo(t, parent, "fix")
	second := fixtureRepo(t, parent, "fixes")
	checkRelation(t, resolved(t, first), second, StatusDifferent, "different_worktree")
}

func TestSeparateGitWorktreeOfSameRepositoryIsDifferent(t *testing.T) {
	parent := t.TempDir()
	first := fixtureRepo(t, parent, "main")
	setupGit(t, first, "commit", "-q", "--allow-empty", "-m", "synthetic")
	second := filepath.Join(parent, "review")
	setupGit(t, first, "worktree", "add", "-q", "--detach", second)
	checkRelation(t, resolved(t, first), second, StatusDifferent, "different_worktree")
}

func TestLinkedWorktreeCanMatchItsOwnNestedCWD(t *testing.T) {
	parent := t.TempDir()
	first := fixtureRepo(t, parent, "main")
	setupGit(t, first, "commit", "-q", "--allow-empty", "-m", "synthetic")
	second := filepath.Join(parent, "review")
	setupGit(t, first, "worktree", "add", "-q", "--detach", second)
	child := filepath.Join(second, "sub")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	checkRelation(t, resolved(t, second), child, StatusMatch, "same_worktree")
}

func TestLiveNonRepositoryDirectoryIsUnknownNotIncorrectWorkspace(t *testing.T) {
	root := fixtureRepo(t, t.TempDir(), "repo")
	checkRelation(t, resolved(t, root), t.TempDir(), StatusUnknown, "listener_worktree_unknown")
}

func TestMissingListenerPathCannotPassViaExpectedPrefix(t *testing.T) {
	root := fixtureRepo(t, t.TempDir(), "repo")
	checkRelation(t, resolved(t, root), filepath.Join(root, "missing"), StatusUnknown, "listener_worktree_unknown")
}

func TestFileAsListenerCWDIsUnknownEvenInsideWorktree(t *testing.T) {
	root := fixtureRepo(t, t.TempDir(), "repo")
	path := filepath.Join(root, "ordinary-file")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	checkRelation(t, resolved(t, root), path, StatusUnknown, "listener_worktree_unknown")
}

func TestUndiscoveredExpectedWorktreeCannotYieldSureVerdict(t *testing.T) {
	checkRelation(t, Worktree{}, t.TempDir(), StatusUnknown, "project_worktree_unknown")
}

func TestRelativeOrEmptyListenerObservationDoesNotUseAgentCurrentDirectory(t *testing.T) {
	root := fixtureRepo(t, t.TempDir(), "repo")
	w := resolved(t, root)
	for _, candidate := range []string{"", ".", "..", "apps/web"} {
		checkRelation(t, w, candidate, StatusUnknown, "listener_worktree_unknown")
	}
}

func TestReplacedOnDiskProjectRootIsNotMistakenForOriginalIdentity(t *testing.T) {
	parent := t.TempDir()
	old := fixtureRepo(t, parent, "repo")
	w := resolved(t, old)
	if err := os.Rename(old, filepath.Join(parent, "previous")); err != nil {
		t.Fatal(err)
	}
	fresh := fixtureRepo(t, parent, "repo")
	checkRelation(t, w, fresh, StatusUnknown, "project_worktree_unknown")
}

func TestCanonicalSymlinkAliasOfLiveCWDStillMatches(t *testing.T) {
	parent := t.TempDir()
	root := fixtureRepo(t, parent, "repo")
	child := filepath.Join(root, "nested")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "alias")
	if err := os.Symlink(child, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks unavailable to this Windows account")
		}
		t.Fatal(err)
	}
	checkRelation(t, resolved(t, root), link, StatusMatch, "same_worktree")
}

func TestCanonicalizationResolvesSymlinkBeforeItsParentComponent(t *testing.T) {
	parent := t.TempDir()
	root := fixtureRepo(t, parent, "repo")
	inside := filepath.Join(root, "inside")
	if err := os.Mkdir(inside, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "alias")
	if err := os.Symlink(inside, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks unavailable to this Windows account")
		}
		t.Fatal(err)
	}
	checkRelation(t, resolved(t, root), link+string(filepath.Separator)+"..", StatusMatch, "same_worktree")
}

func TestDanglingSymlinkIsNotTreatedAsAProjectAlias(t *testing.T) {
	parent := t.TempDir()
	root := fixtureRepo(t, parent, "repo")
	link := filepath.Join(root, "vanished")
	if err := os.Symlink(filepath.Join(parent, "does-not-exist"), link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks unavailable to this Windows account")
		}
		t.Fatal(err)
	}
	checkRelation(t, resolved(t, root), link, StatusUnknown, "listener_worktree_unknown")
}

func TestGitWorktreeResolutionPreservesOrdinarySpaces(t *testing.T) {
	root := fixtureRepo(t, t.TempDir(), "demo with spaces")
	checkRelation(t, resolved(t, root), root, StatusMatch, "same_worktree")
}

func TestBareRepositoryDoesNotProveAnApplicationWorkspace(t *testing.T) {
	parent := t.TempDir()
	root := fixtureRepo(t, parent, "repo")
	bare := filepath.Join(parent, "bare.git")
	setupGit(t, parent, "init", "-q", "--bare", "--template="+t.TempDir(), bare)
	checkRelation(t, resolved(t, root), bare, StatusUnknown, "listener_worktree_unknown")
}

func TestExplicitResolutionIgnoresInheritedGitDirectoryAndConfigurationOverrides(t *testing.T) {
	root := fixtureRepo(t, t.TempDir(), "repo")
	t.Setenv("GIT_DIR", filepath.Join(root, "unrelated-metadata"))
	t.Setenv("GIT_WORK_TREE", t.TempDir())
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "core.bare")
	t.Setenv("GIT_CONFIG_VALUE_0", "not-a-boolean")
	if _, err := ResolveWorktree(root); err != nil {
		t.Fatal("inherited Git overrides leaked into discovery")
	}
}

func TestResolveErrorDoesNotContainCallerPathOrGitOutput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private-path-canary")
	w, err := ResolveWorktree(path)
	if !errors.Is(err, errWorkspace) || w.root != "" || strings.Contains(err.Error(), "private-path-canary") {
		t.Fatal("invalid path leaked or produced a worktree identity")
	}
}

func TestConfiguredGitWorktreeOutsideExplicitCWDDoesNotPassContainment(t *testing.T) {
	parent := t.TempDir()
	root := fixtureRepo(t, parent, "repository")
	sibling := filepath.Join(parent, "configured-elsewhere")
	if err := os.Mkdir(sibling, 0700); err != nil {
		t.Fatal(err)
	}
	setupGit(t, root, "config", "--local", "core.worktree", sibling)
	if _, err := ResolveWorktree(root); !errors.Is(err, errWorkspace) {
		t.Fatal("Git's configured top-level outside the observed CWD was trusted")
	}
}

func TestResolvingWorkspaceDoesNotModifyGitConfigOrItsTimestamp(t *testing.T) {
	root := fixtureRepo(t, t.TempDir(), "repo")
	path := filepath.Join(root, ".git", "config")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = resolved(t, root)
	result, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(original) != string(result) || stat.ModTime().Sub(after.ModTime()) != time.Duration(0) {
		t.Fatal("fixture config contents or modification time changed")
	}
}
