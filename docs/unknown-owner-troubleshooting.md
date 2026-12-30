# A responding preview, but Agent Preflight says unknown

HTTP reachability does not establish which checkout owns a listener. A [VS Code remote agent-browser test plan](https://github.com/microsoft/vscode/issues/345466) includes same-port tests on different session hosts; a [Codex visibility request](https://github.com/openai/codex/issues/42244) illustrates why identifying a process and its checkout matters when several threads are running. Agent Preflight does not identify remote hosts, tunnels, browser routing, or served build contents.

This guide applies to the supported Linux CLI, v0.2.1, run as an ordinary user on the same host and network namespace as the intended listener. An unknown result is neither a match nor proof of a different checkout. Do not elevate privileges or relax procfs protections to obtain a match.

## Make unknown stop the next step

Set `EXPECTED_CHECKOUT`, `DEV_ADDRESS`, and `DEV_PORT` for an intended disposable checkout and listener. Configure the browser with the same literal address and port; bracket `::1` in URLs. Run this as a separate shell/CI step:

```sh
: "${EXPECTED_CHECKOUT:?set the intended checkout root}"
: "${DEV_ADDRESS:?set 127.0.0.1 or ::1}"
: "${DEV_PORT:?set the exact port used by the test}"
status=0
agent-preflight --project "$EXPECTED_CHECKOUT" --address "$DEV_ADDRESS" --port "$DEV_PORT" --format json || status=$?
case "$status" in
  0) printf 'Directory matches; verify served content separately.\n' >&2 ;;
  1) printf 'Different checkout; stop.\n' >&2 ;;
  2) printf 'Unknown or invalid input; stop.\n' >&2 ;;
  *) printf 'Unexpected command failure; stop.\n' >&2; status=2 ;;
esac
exit "$status"
```

Read the JSON reason when present. Invalid arguments can exit 2 with a diagnostic on stderr and no JSON receipt. Exit 0 matches directory evidence only: follow the [separate browser endpoint and served-build checks](field-note.md#attach-evidence-before-qa-acceptance) before final acceptance.

## Read the reason, not a guessed owner

The examples below are synthetic cases covered by the source tests; actual procfs availability differs between ordinary-user environments.

| Reason | Disposable or synthetic example | Safe next step |
| --- | --- | --- |
| `listener_owner_unknown` | A synthetic socket row has a different owner UID, or a socket owner cannot be established from accessible procfs. | Confirm the intended test server was launched in the ordinary-user session you are checking. If owner evidence remains unavailable, stop. |
| `listener_scope_unknown` | An IPv6 wildcard socket may also cover the IPv4 endpoint, or TCP-table evidence is incomplete. | Confirm which literal endpoint the test will actually use. Check IPv6 only if it is the intended endpoint, not as a fallback to manufacture a match. |
| `listener_ambiguous` | Two different socket inodes match the endpoint, or two processes hold the same socket. | In a disposable fixture you control, use a single clearly scoped listener. Do not terminate unrelated processes or guess which one owns the endpoint. |
| `listener_worktree_unknown` | A disposable listener is launched from outside a resolvable Git checkout. | Confirm the intended checkout root and the test server's launch directory. A common Git directory or similar branch name does not establish checkout identity. |

`listener_cwd_unknown`, `listener_changed`, and `no_listener` are also unknown results. A connection or HTTP success does not repair missing ownership evidence. If evidence is unresolved, leave acceptance pending.

For implementation and synthetic fixtures, see [procfs classification](../proc_linux.go), [worktree comparison](../preflight.go), [procfs tests](../proc_linux_test.go), [preflight tests](../preflight_test.go), and the [disposable same-port fixture](../fixtures/README.md).
