# One port, two checkouts

Two disposable Linux listeners share port 33501 in this recorded fixture. With checkout A as the expected directory, `127.0.0.1` returns **match**, while `::1` returns **different**. The answers reverse when checkout B is expected.

The port number never changed. The literal address determined which listener was checked: `127.0.0.1:33501` versus `[::1]:33501`. These verdicts describe the listener’s working directory, not which files a web app actually serves. A fresh run can use a different port.

[All four recorded verdicts](../proof/same-port-comparison.json) · [Fixture setup](../fixtures/README.md)

## Keep a browser test from running against a different checkout

A [VS Code user report](https://github.com/microsoft/vscode/issues/313472) describes a worktree server falling back to another port while tests keep using the main workspace's port. To check the **intended** endpoint, run this step immediately before browser tests on the same Linux host, as the same user. Set `EXPECTED_CHECKOUT` to the intended checkout root and `DEV_PORT` to the port the tests will actually use; configure their base URL with the same literal address.

```sh
: "${EXPECTED_CHECKOUT:?set the intended checkout root}"
: "${DEV_PORT:?set the exact port used by the tests}"
agent-preflight --version > preflight-version.txt || exit "$?"
git -C "$EXPECTED_CHECKOUT" rev-parse --verify HEAD > expected-commit.txt || exit "$?"
status=0
agent-preflight --project "$EXPECTED_CHECKOUT" --address 127.0.0.1 --port "$DEV_PORT" --format json > preflight.json || status=$?
printf '%s\n' "$status" > preflight-exit.txt || exit "$?"
[ "$status" -eq 0 ] || exit "$status"
```

Exit 0 allows the browser test step, not final QA acceptance. Exit 1 means a different checkout; exit 2 means unknown or invalid input. Both stop the step. For an IPv6 listener use `::1` in the check and `[::1]` in the browser URL. An IPv4 match never stands in for missing IPv6 evidence. This does not identify the correct port for you or prove what content the server returns.

## Attach evidence before QA acceptance

In the same QA record, attach:

- **Selected endpoint and result:** `preflight-version.txt`, `preflight.json` and `preflight-exit.txt` (the actual exit code). A report for `127.0.0.1:33501` is not a report for `[::1]:33501`.
- **Browser evidence:** the literal base URL configured for the test, and the actual final URL observed in the browser after navigation/redirects (e.g. `http://[::1]:33501/`). Confirm the browser used the endpoint checked by the receipt; a hostname alone does not establish its address family.
- **Commit evidence:** the intended checkout commit from `expected-commit.txt`, plus independent evidence of the version/build actually being served (for example, trusted application build metadata or a launch/build receipt tying the served artifact to a commit). Compare the two. If uncommitted changes affect the build, record that fact rather than treating a commit ID as a complete content identity.

If ownership evidence is absent, different or unknown, stop. If the browser endpoint, served build or commit cannot be corroborated, mark acceptance pending even when preflight returned match. These are manual or QA-workflow attachments: Agent Preflight never opens a browser, sends an HTTP request, inspects the served files or emits commit IDs. Before sharing receipts outside your team, redact credentials, tokens and sensitive URL parameters; keep private evidence local when necessary.

To reproduce the underlying decision without anyone's project, in this repository run `python3 scripts/demo-address.py "$(command -v agent-preflight)"` on Linux with Git, Python 3, accessible same-user procfs and IPv6 loopback. The fixture creates its own disposable two-worktree listeners and asserts the four exit codes `0, 1, 1, 0`; it does not change an existing server.

[Troubleshoot unknown or invalid preflight results without elevating permissions](unknown-owner-troubleshooting.md).

## Check a handoff before running tests in a linked checkout (Linux)

A [public LobeHub acceptance playbook](https://github.com/lobehub/lobehub/blob/canary/.agents/acceptance/common-mistakes.md#l-s21--starting-the-dev-server-by-a-relative-path-from-a-worktree) documents a real failure class: a command run from the wrong checkout can start a healthy server while testing the wrong change. A separate [Codex handoff report](https://github.com/openai/codex/issues/34238) describes the worktree attachment problem, and [Claude Code issue 88967](https://github.com/anthropics/claude-code/issues/88967) describes a stale worktree commit. These are different failures; Agent Preflight does not repair them, detect an editing path by itself, or compare commit IDs. The following local wrapper checks shell/commit identity separately using Git, then checks the listener using the published Linux CLI.

Ask the handing-off person or trusted job record for the intended absolute checkout path and full immutable commit ID **before** starting a receiving shell. Do not derive the intended commit from the receiving shell itself. Run the wrapper from the actual shell that will run the browser test, with the exact literal address and port that its base URL uses. The shell may be inside a subdirectory of the checkout. Start with an ordinary shell without Git-local environment overrides; those variables can redirect Git's working-tree or metadata lookup, so the wrapper refuses them (including empty values) instead of silently trusting or changing them. It also checks the physical working directory is contained in the resolved root. Set `AP_BIN` to the absolute path of the [checksum-verified stable Linux v0.2.1 executable](https://gamail767yo-a11y.github.io/agent-preflight/#reproduce). This recipe needs ordinary Git, a POSIX shell and same-user Linux procfs access, and the standard Linux `printenv` utility, not an elevated permission or install hook.

Save the following as a local script outside the repository changes, for example `/path/to/check-handoff.sh`:

```sh
#!/bin/sh
set -eu
umask 077

: "${EXPECTED_CHECKOUT:?handoff must provide the intended checkout path}"
: "${EXPECTED_HEAD:?handoff must provide the full intended commit ID}"
: "${DEV_ADDRESS:?set the exact loopback address}"
: "${DEV_PORT:?set the exact port used by browser tests}"
: "${AP_BIN:?set the absolute path to the checksum-verified Linux v0.2.1 binary}"

# Git-local environment variables can redirect identity lookups to another
# checkout. Refuse even empty overrides; never print their names or values.
git_env_names=$(git rev-parse --local-env-vars) || exit 2
for name in $git_env_names; do
  if printenv "$name" >/dev/null 2>&1; then
    printf '%s\n' 'STOP: run from a shell with no Git-local environment overrides.' >&2
    exit 2
  fi
done
cwd=$(pwd -P) || exit 2

expected_root=$(git -C "$EXPECTED_CHECKOUT" rev-parse --show-toplevel) || exit 2
actual_root=$(git rev-parse --show-toplevel) || exit 2
expected_root=$(cd "$expected_root" && pwd -P) || exit 2
actual_root=$(cd "$actual_root" && pwd -P) || exit 2
# A normal shell may be in a subdirectory, but never outside its actual root.
if [ "$actual_root" != / ]; then
  case "$cwd" in
    "$actual_root"|"$actual_root"/*) ;;
    *) printf '%s\n' 'STOP: physical shell location is outside the Git checkout.' >&2; exit 2 ;;
  esac
fi
if [ "$actual_root" != "$expected_root" ]; then
  printf '%s\n' 'STOP: current shell is in a different checkout.' >&2
  exit 2
fi
actual_head=$(git -C "$actual_root" rev-parse --verify HEAD) || exit 2
if [ "$actual_head" != "$EXPECTED_HEAD" ]; then
  printf '%s\n' 'STOP: current checkout HEAD differs from the handoff commit.' >&2
  exit 2
fi
case "$DEV_ADDRESS" in
  127.0.0.1|::1) ;;
  *) printf '%s\n' 'STOP: specify the exact literal loopback address.' >&2; exit 2 ;;
esac
case "$AP_BIN" in
  /*) ;;
  *) printf '%s\n' 'STOP: use an absolute binary path.' >&2; exit 2 ;;
esac
if [ "$("$AP_BIN" --version)" != 0.2.1 ]; then
  printf '%s\n' 'STOP: expected the verified Linux v0.2.1 binary.' >&2
  exit 2
fi

receipt_dir=$(mktemp -d "${TMPDIR:-/tmp}/agent-preflight-handoff.XXXXXX") || exit 2
printf '%s\n' '0.2.1' > "$receipt_dir/preflight-version.txt"
printf '%s\n' "$EXPECTED_HEAD" > "$receipt_dir/expected-commit.txt"
status=0
"$AP_BIN" --project "$actual_root" --address "$DEV_ADDRESS" --port "$DEV_PORT" \
  --format json > "$receipt_dir/preflight.json" || status=$?
printf '%s\n' "$status" > "$receipt_dir/preflight-exit.txt"
printf 'Private local evidence: %s\n' "$receipt_dir"
[ "$status" -eq 0 ] || exit "$status"

after_head=$(git -C "$actual_root" rev-parse --verify HEAD) || exit 2
if [ "$after_head" != "$EXPECTED_HEAD" ]; then
  printf '%s\n' 'STOP: checkout HEAD changed during preflight.' >&2
  exit 2
fi
printf '%s\n' 'Checkout, handoff HEAD and listener matched. Check the served build separately.'
```

From the shell that received the work, pass only values from the intended handoff and actual browser configuration:

```sh
EXPECTED_CHECKOUT=/path/to/intended-worktree \
EXPECTED_HEAD='FULL_COMMIT_FROM_HANDOFF' \
DEV_ADDRESS=127.0.0.1 DEV_PORT=3000 \
AP_BIN=/absolute/path/to/agent-preflight \
sh /path/to/check-handoff.sh
```

Replace the illustrative commit placeholder and paths with real values (use the full hash, not a branch name). If the browser uses IPv6, set `DEV_ADDRESS=::1` and its base URL to the corresponding bracketed endpoint.

A local synthetic verification with two linked worktrees at different commits, two disposable IPv4 loopback listeners and the checksum-verified v0.2.1 binary produced:

| Case | Result |
| --- | --- |
| Receiving shell in the other checkout | wrapper exit 2, stops before CLI |
| Receiving shell in the intended checkout, but supplied handoff commit differs | wrapper exit 2, stops before CLI |
| Intended checkout and commit, listener in the other checkout | CLI exit 1, `different_worktree` |
| Intended checkout and commit, listener in the same checkout | CLI exit 0, `same_worktree` |
| Receiving shell in a subdirectory of the intended checkout, same listener | CLI exit 0, `same_worktree` |
| Inherited Git-local environment redirects from a sibling checkout or a directory outside Git | wrapper exit 2, stops before CLI |
| An inherited empty Git-local environment override | wrapper exit 2, stops before CLI |

The override tests used `GIT_DIR` and `GIT_WORK_TREE`, including an empty variable; they produced no receipt and printed no override values.

The wrapper's local Git guard also uses exit 2 to stop on insufficient or contradictory evidence. These are local workflow checks, not new Agent Preflight options or output fields. A match does not prove that the branch has no uncommitted changes, that the server is healthy, or that its served files/build correspond to that commit. A server, shell or worktree may change after the check. Require the independent browser endpoint and served-build evidence described above before final acceptance; do not use the receipt to stop another person's process or bypass permission checks. Keep the temporary receipt directory local, and remove it when no longer needed. Only the synthetic verification was performed; no LobeHub, Codex, Claude Code, or third-party project was run or endorsed by this test.
