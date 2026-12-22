# Verify the checkout guard against manual observations

On Linux with Git, `lsof` and Python 3, build the CLI and run:

```sh
go build -buildvcs=false -o agent-preflight ./cmd/agent-preflight
python3 scripts/compare.py ./agent-preflight
```

The checker uses the repository's synthetic topology but starts an independent
Python fixture process with an OS-assigned IPv4 loopback port. It queries
[lsof](https://github.com/lsof-org/lsof/blob/master/Lsof.8) with both that exact
port and the known fixture PID, reads only that process's working directory,
and uses [Git](https://git-scm.com/docs/git-rev-parse) to compare the checkout
roots. An expected directory and the listener may be siblings inside the same
checkout. The linked checkouts point to the *same* commit and common Git
directory, so branches or commit IDs cannot substitute for path evidence.
A second controlled socket stays bound without listening to demonstrate a
no-listener case with the port reserved against unrelated claims. A listener
started outside every synthetic Git checkout is separately treated as unknown.

This validates directory-scope and listener evidence on these cases, not which
files the server really serves. The checker sends no HTTP request, probes
no port range and does not query unrelated listeners. It stops only the one
synthetic child it started. It is not a speed benchmark and says nothing about
inaccessible OS processes, containers, macOS or Windows.

## Alternatives and motivation

- [Codex #69435](https://github.com/openai/codex/issues/69435), December 19,
  2026, reports seeing a preview from the main checkout instead of an intended
  worktree, alongside a distinct uncommitted-work loss. The port check does not
  diagnose the deletion mechanism, recover data or fix Codex.
- [Playwright webServer](https://playwright.dev/docs/test-webserver) can start or
  reuse a reachable endpoint. Its documented reuse criterion is availability,
  not Git checkout identity. The tools are complementary, not competitors.
- The [worktree-port-check author](https://dev.to/arthur031221/when-a-preview-port-belongs-to-the-wrong-git-worktree-1c8b)
  describes a closely overlapping tool; among other differences, it reports
  Git common directory and process details. Its linked public source was not
  available when checked, so the exact release and license could not be
  verified and that executable was not run here.
- [Portless](https://portless.sh/configuration) and
  [Worktrunk](https://worktrunk.dev/tips-patterns/) offer ways to give worktrees
  distinct endpoints. Agent Preflight observes an existing listener, not a
  router, process supervisor or replacement for these preventive tools.
