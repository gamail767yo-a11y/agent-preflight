package preflight

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A linked checkout of a submodule must not collapse to its shared Git
// administrative directory, the submodule's main checkout or its superproject.
func TestLinkedSubmoduleWorktreeRetainsPhysicalCheckoutIdentity(t *testing.T) {
	root := t.TempDir()
	origin := fixtureRepo(t, root, "source")
	setupGit(t, origin, "commit", "-q", "--allow-empty", "-m", "synthetic source")
	parent := fixtureRepo(t, root, "parent")

	// Allow only the local file transport in this test-owned setup command.
	// Production Git discovery still disables all protocols, and no remote
	// URL, configured hook or user repository is involved.
	cmd := exec.Command("git", "--no-pager", "-c", "core.hooksPath="+t.TempDir(),
		"-c", "init.templateDir="+t.TempDir(), "-C", parent,
		"submodule", "add", "-q", "--", origin, "module")
	for _, value := range discoveryEnv() {
		if !strings.HasPrefix(value, "GIT_ALLOW_PROTOCOL=") {
			cmd.Env = append(cmd.Env, value)
		}
	}
	cmd.Env = append(cmd.Env, "GIT_ALLOW_PROTOCOL=file")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("local synthetic submodule setup failed: %v: %s", err, output)
	}
	setupGit(t, parent, "commit", "-q", "-m", "synthetic superproject")
	module := filepath.Join(parent, "module")
	linked := filepath.Join(root, "linked")
	setupGit(t, module, "worktree", "add", "-q", "--detach", linked)

	// Establish that this is a real submodule with a linked checkout and the
	// same committed content, not two unrelated test repositories.
	if strings.TrimSpace(setupGit(t, module, "rev-parse", "--show-superproject-working-tree")) == "" {
		t.Fatal("fixture is not a submodule checkout")
	}
	if setupGit(t, module, "rev-parse", "HEAD") != setupGit(t, linked, "rev-parse", "HEAD") {
		t.Fatal("fixture checkouts have different commits")
	}
	if setupGit(t, module, "rev-parse", "--path-format=absolute", "--git-common-dir") !=
		setupGit(t, linked, "rev-parse", "--path-format=absolute", "--git-common-dir") {
		t.Fatal("fixture checkouts do not share Git administrative metadata")
	}

	nested := filepath.Join(linked, "nested")
	if err := os.Mkdir(nested, 0700); err != nil {
		t.Fatal(err)
	}
	checkRelation(t, resolved(t, linked), nested, StatusMatch, "same_worktree")
	checkRelation(t, resolved(t, module), nested, StatusDifferent, "different_worktree")
	checkRelation(t, resolved(t, parent), nested, StatusDifferent, "different_worktree")
}
