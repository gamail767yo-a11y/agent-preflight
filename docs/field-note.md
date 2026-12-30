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
