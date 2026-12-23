# One port, two checkouts

Two disposable Linux listeners share port 33501 in this recorded fixture. With checkout A as the expected directory, `127.0.0.1` returns **match**, while `::1` returns **different**. The answers reverse when checkout B is expected.

The port number never changed. The literal address determined which listener was checked. These verdicts describe the listener’s working directory, not which files a web app actually serves. A fresh run can use a different port.

[All four recorded verdicts](../proof/same-port-comparison.json) · [Fixture setup](../fixtures/README.md)

## Keep a browser test from running against a different checkout

A [VS Code user report](https://github.com/microsoft/vscode/issues/313472) describes a worktree server falling back to another port while tests keep using the main workspace's port. To check the **intended** endpoint, run this step immediately before browser tests on the same Linux host, as the same user. Set `EXPECTED_CHECKOUT` to the intended checkout root and `DEV_PORT` to the port the tests will actually use; configure their base URL with the same literal address.

```sh
: "${EXPECTED_CHECKOUT:?set the intended checkout root}"
: "${DEV_PORT:?set the exact port used by the tests}"
agent-preflight --project "$EXPECTED_CHECKOUT" --address 127.0.0.1 \\
  --port "$DEV_PORT" --format json || exit "$?"
```

Exit 0 allows the next CI step. Exit 1 means a different checkout; exit 2 means unknown or invalid input. Both stop the step. For an IPv6 listener use `::1` in the check and `[::1]` in the browser URL. This does not identify the correct port for you or prove what content the server returns.

To reproduce the underlying decision without anyone's project, in this repository run `python3 scripts/demo-address.py "$(command -v agent-preflight)"` on Linux with Git, Python 3, accessible same-user procfs and IPv6 loopback. The fixture creates its own disposable two-worktree listeners and asserts the four exit codes `0, 1, 1, 0`; it does not change an existing server.
