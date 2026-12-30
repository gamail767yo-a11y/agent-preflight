# Contributing to Agent Preflight

Small documentation corrections, synthetic reproductions and focused
regression tests are welcome. A useful failed or blocked test is as valuable
as a passing test. No benchmark, popularity claim or private project sample is
needed.

## Start with an existing issue

Look at the [open issues](https://github.com/gamail767yo-a11y/agent-preflight/issues)
and [help wanted tasks](https://github.com/gamail767yo-a11y/agent-preflight/labels/help%20wanted).
If a task fits your available tools, you can describe your planned approach
in its existing thread before changing code. Keep each contribution focused;
reports without a patch are also useful.

## Reproduce using disposable data

- Stable is v0.2.1 for Linux x86-64. Use its checksum-verified package or
  exact tagged source as explained in the [README](README.md#60-second-quickstart-linux).
  Do not assume the current development checkout and a published binary are
  the same revision.
- Experimental platform packages are separate. Identify the exact package,
  architecture and version, and read the [pinned preview guide](https://github.com/gamail767yo-a11y/agent-preflight/blob/696a2977acddb72aade65a37c3c86aa5cf8a4b6f/docs/platform-previews-install.md).
  Verify the published SHA-256 before extracting or running a package.
  The macOS BSD TCP preview is limited; Windows passive observation
  deliberately returns unknown (exit 2), and cooperative modes have
  distinct exit meanings. Do not interpret them as Linux parity.
- Use a new disposable checkout with dummy files, the same user, and
  fixture-owned loopback listeners on OS-selected ports. The [fixture notes](fixtures/README.md)
  explain the controlled setup. Never test someone else's process,
  private repository or a production server.
- Do not escalate privileges or disable OS protection to obtain a pass.
  If prerequisites or evidence are unavailable, stop and report that.
  The CLI has no HTTP request path; the served-content integration test's
  separate HTTP request is restricted to its own synthetic listener.

For Linux development checkout tests (Go 1.22+ and Git):

```sh
GOFLAGS=-buildvcs=false go test -count=1 ./...
GOFLAGS=-buildvcs=false go vet ./...
GOFLAGS=-buildvcs=false go build ./cmd/agent-preflight
```

The established [Linux CI](.github/workflows/ci.yml) also checks the Node demo.
Use the workflow's commands for affected demo changes. Development tests
cannot substitute for native tests of another operating system.

## Sharing results safely

In the relevant issue, use a concise report:

- Exact public source commit or release version/package and checksum result.
- OS version, CPU architecture and relevant public Git/Python/Go versions.
- Synthetic steps, expected result, actual exit code, status and reason,
  and evidence scope when the preview emits one. If unavailable, say so.
- Whether the fixture completed normally, stopped on an assertion, or was
  blocked by setup, permissions or OS protections.

Share only the necessary redacted values. Do not attach raw receipts, logs,
screenshots, absolute paths, personal repository names, private commits,
port numbers, PIDs, environment variables, keys, or account/device
identifiers. Never include real application content. A matching checkout is
not proof of a served build, exact commit, browser route or future listener.

## Proposing a patch

Use an isolated branch and a small pull request targeting the main branch.
Explain the specific issue, expected behavior and the test that proves it;
include actual commands and observed results, noting anything not run.
Keep code and documentation within the supported version/platform scope.

Reports and patches are triaged by the available maintainers against
reproducible evidence, scope and privacy. If additional information is
needed, it should be requested in the relevant issue without private data.
Changes require independent review and passing applicable repository checks;
a volunteer report does not replace mandatory native CI. No response time,
acceptance or release schedule is promised.
