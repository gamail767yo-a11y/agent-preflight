# Agent Preflight

**[▶ Watch the short video walkthrough (MP4)](https://github.com/gamail767yo-a11y/agent-preflight/releases/download/v0.2.0/agent-preflight-cinematic.mp4)**

[**Try the no-install proof demo**](https://gamail767yo-a11y.github.io/agent-preflight/) · [**Download v0.2.1 (Linux x86-64)**](https://github.com/gamail767yo-a11y/agent-preflight/releases/tag/v0.2.1)

**Check the checkout evidence for one local dev-server port before opening a preview.**

Agent Preflight is a small, read-only Go CLI for local development. Instead
of assuming that a responding port belongs to the checkout you intended, it
looks for a same-user listener on the one loopback port you name and checks
the evidence it can obtain about the listener's working directory.

**Platform availability:** v0.2.1 is the stable Linux x86-64 release. For feedback, the separate [v0.3.0-preview.1 release](https://github.com/gamail767yo-a11y/agent-preflight/releases/tag/v0.3.0-preview.1) offers an experimental macOS BSD TCP evidence check (Intel and Apple Silicon), plus Windows x64/ARM64 listener diagnostics and a cooperative/trusted-child demo. Windows does **not** provide passive worktree-ownership verification: passive observation returns unknown (exit 2); cooperative results use distinct exit codes. These previews are not full cross-platform parity. See the [preview install and scope guide](https://github.com/gamail767yo-a11y/agent-preflight/blob/696a2977acddb72aade65a37c3c86aa5cf8a4b6f/docs/platform-previews-install.md) before choosing a package.

[Worked example: One port, two checkouts](docs/field-note.md)

## Why a port number is not enough

A preview may respond on the expected **numeric port** while serving another Git worktree. In a [disposable two-listener experiment](proof/same-port-comparison.json), IPv4 was owned by checkout A and IPv6 by checkout B. The earlier IPv4-only version reported a match for its default IPv4 endpoint and could not inspect `::1`. The current version separates the endpoints:

| Expected checkout | 127.0.0.1 | ::1 |
| --- | --- | --- |
| A | match (exit 0) | different (exit 1) |
| B | different (exit 1) | match (exit 0) |

Both synthetic listeners used exactly the same numeric port. These results are from actual local processes, not a speed benchmark or proof that a responding web server serves the intended files. Reproduce them with `python3 scripts/demo-address.py ./agent-preflight` after building, on Linux with Git, Python 3, accessible procfs and IPv6 loopback.

### A matching working directory is not a matching website

The Linux integration fixture deliberately starts one HTTP listener with checkout A as its process working directory and checkout B as its document directory. Both are disposable Git worktrees with different dummy marker files. Run:

```sh
GOFLAGS=-buildvcs=false go test -v -count=1 -run '^TestServedContentFixture

**Version warning (Linux):** the [Homebrew tap](https://github.com/gamail767yo-a11y/homebrew-tap/blob/main/Formula/agent-preflight.rb) currently installs **v0.2.0**, not the latest stable release **v0.2.1**. Check `agent-preflight --version` before reproducing a report. For v0.2.1, use its checksum-verified Linux archive or source build below. The separate v0.3.0-preview.1 release is a prerelease, not a replacement for stable Linux.

**Homebrew on Linux (v0.2.0):**

```sh
brew install gamail767yo-a11y/tap/agent-preflight
agent-preflight --version
```

Expect `0.2.0` from the current formula, which builds the tagged source. Its listener check needs Linux `/proc`; the formula and stable release are not macOS or Windows ports.

**Already have Go 1.22+?** Use the v0.2.1 source build below. The original v0.2.0 tag has a local module name and is **not** a supported `go install …@v0.2.0` target. The v0.2.1 checkout has the canonical module path; the documented source build was verified in [CI](https://github.com/gamail767yo-a11y/agent-preflight/actions/runs/51381015929).

**No Go compiler?** Download the [v0.2.1 Linux x86-64 binary](https://github.com/gamail767yo-a11y/agent-preflight/releases/download/v0.2.1/agent-preflight-linux-x86_64.tar.gz) and [its SHA-256 file](https://github.com/gamail767yo-a11y/agent-preflight/releases/download/v0.2.1/agent-preflight-linux-x86_64.tar.gz.sha256) into an empty directory. Check it with `sha256sum -c agent-preflight-linux-x86_64.tar.gz.sha256`, then extract with `tar -xzf agent-preflight-linux-x86_64.tar.gz` and run `./agent-preflight --version`. Expect version `0.2.1`. This is a public Linux release asset, not an expiring CI artifact.

**Build from a checkout instead:**

```sh
git clone --branch v0.2.1 https://github.com/gamail767yo-a11y/agent-preflight.git
cd agent-preflight
go build -buildvcs=false -o agent-preflight ./cmd/agent-preflight
./agent-preflight --project /path/to/your/checkout --address 127.0.0.1 --port 3000 --format json
```

Replace the checkout path and port with the values for your already running server. The check is read-only and sends no HTTP request. Exit 2 is uncertainty, not permission to proceed.

[Successful push builds](https://github.com/gamail767yo-a11y/agent-preflight/actions/workflows/ci.yml) can also contain a native Linux x86-64 tar.gz and SHA-256 file under **Artifacts**. These are signed-in GitHub Actions downloads with limited retention, not registry packages. Extract the archive, verify its checksum (with `sha256sum -c`), and invoke `./agent-preflight` from the extracted directory. These stable-branch artifacts do not include macOS or Windows binaries; use the separate prerelease packages above for the scoped previews.

## Build and run

Use Linux with a normally accessible `/proc`, Git on PATH, and
[Go](https://go.dev/dl/) 1.22 or newer. The checked build toolchain is Go 1.27.5, and the project has no
third-party module dependencies. Build from the extracted source folder; `-buildvcs=false` avoids trying to stamp ancestor Git metadata into a source-archive build:

```sh
go build -buildvcs=false -o agent-preflight ./cmd/agent-preflight
./agent-preflight --project /absolute/path/to/expected-checkout --port 3000
./agent-preflight --project /absolute/path/to/expected-checkout --port 3000 --format json
./agent-preflight --project /absolute/path/to/expected-checkout --port 3000 --address ::1 --format json
```

Pass a single numeric port (1–65535), not a URL or a range. Run it on the same Linux host and in the same network namespace as your
intended server, as the same user. The project path may be a subdirectory
inside a supported Git checkout; local Git resolves it to its checkout root.
It examines exactly one literal TCP endpoint. The default is `127.0.0.1`; 
select native IPv6 with `--address ::1`. A browser may use a different one 
when you type a hostname, so pass the address from the actual bound endpoint. 
IPv4 and IPv6 checkouts can differ even on the same numeric port. On the IPv4 
path, possible IPv6 wildcard/mapped overlap still returns unknown rather than 
guessing. The explicit IPv6 path does not fall back to IPv4. No DNS, TCP connection, HTTP request, credentials or browser are
needed by the stable Linux diagnostic. It is not a remote client. In the
stable Linux source described here, macOS and Windows process lookup are not
implemented. The separate preview release above has different, explicitly
limited platform modes. Running the Linux version inside WSL can only inspect a server in its accessible Linux environment and network namespace; it is not native Windows process lookup.

### Try it without your dev server

The native tests start their own disposable loopback listener with an
OS-assigned port and use synthetic Git directories. They do not connect
to your existing services. Install Git for this fixture, then run:

```sh
GOFLAGS=-buildvcs=false go test -v -count=1 -run '^TestNativeFixture' ./...
```

The [fixture notes](fixtures/README.md) explain the controlled setup.
[Comparison notes](docs/comparison.md) show how to check the results
against independently observed listener/cwd facts using Git and `lsof`.

## Read and use the result

| Exit | JSON status | Meaning |
| --- | --- | --- |
| 0 | `match` | The one attributable listener's current directory resolves to the same supported Git checkout root. |
| 1 | `different` | The listener's current directory resolves to a different recognized Git checkout, including another linked worktree of the same repository. |
| 2 | `unknown` or invalid input | There is no supported verdict: no visible listener, a non-Git or unsupported checkout, insufficient OS evidence, ambiguous or changing listeners, or a setup/argument error. |

For scripts, use the built executable and inspect its exit code, not a
substring in text output. The Go launcher can wrap a child’s nonzero status. Normal reports go to stdout, including nonzero diagnostic results. Invalid command-line syntax writes a short usage error to stderr and does not produce a report.
JSON includes `schema_version`, `status`, `reason` and the selected
`endpoint`; it omits PID, cwd, branch, arguments and environment. Use
`--format html > preflight.html` for a local visual report.

For example, write an HTML receipt without treating a nonzero result as
permission to proceed:

```sh
if ./agent-preflight --project "$PROJECT_DIR" --port "$PORT" --format html > preflight.html; then
  printf '%s\n' 'Directory evidence matched.'
else
  printf 'Preflight did not pass (exit %s). See preflight.html or stderr.\n' "$?"
fi
```

A directory match is not proof of the branch, exact commit, serving files,
browser route, application identity, or health. A service can serve content
from a different location, rewrite requests, or change after the check.
Treat unavailable ownership or working-directory evidence as unknown,
including when Docker, an IDE, a tunnel, shared sockets or several workers
sit between you and the application. Check the launch command or
application output separately if identity or version matters.

**Before accepting a browser/QA result:** keep the tool version and preflight JSON
with the selected literal endpoint (e.g. `127.0.0.1:3000` or `[::1]:3000`).
Also attach the actual browser URL and independently obtained served-build/commit
evidence alongside the intended checkout's commit. A directory match or
`git rev-parse HEAD` in the expected checkout alone does not prove which commit
the browser is seeing. Missing or mismatched evidence should block acceptance;
do not substitute an IPv4 match for missing IPv6 evidence. These additional
details are supplied by the tester or QA workflow, not collected by the CLI.
See the [QA evidence checklist](docs/field-note.md#attach-evidence-before-qa-acceptance).

Agent Preflight does not scan port ranges, change the repository, start or
stop an existing service, kill any other process, reserve a port, or manage
server lifecycles.

## Why this exists

[Playwright's current test options](https://playwright.dev/docs/api/class-testconfig)
distinguish both loopback families, while [Vite issue #23312](https://github.com/vitejs/vite/issues/23312)
shows that a hostname can lead a client to the wrong family. That issue is
about Windows; Agent Preflight reproduces only the underlying two-address
ownership ambiguity on its **Linux** synthetic fixture, not the Windows bug.

A [December 19, 2026 Codex report](https://github.com/openai/codex/issues/69435)
described port 3000 serving the main checkout rather than a feature
worktree. That incident also involved separate lost-worktree preservation
concerns. The [request for better local server visibility](https://github.com/openai/codex/issues/42244)
describes developers manually checking listener and process information
when multiple tasks are running. These reports motivate a local ownership
check, not a claim that this tool repairs Codex, preserves uncommitted work,
or fixes preview/browser behavior.

You can inspect one server with system tools such as `lsof` or Linux
`ss` and process metadata. Agent Preflight turns a narrowly scoped check
into a reusable guard with explicit uncertainty; it does not replace those
tools or a process supervisor. [Playwright's web server configuration](https://playwright.dev/docs/test-webserver)
can launch a new server or reuse an available endpoint. This tool is a
separate preflight check when you intend to reuse an existing server, not
a readiness check. [The author's worktree-port-check write-up](https://dev.to/arthur031221/when-a-preview-port-belongs-to-the-wrong-git-worktree-1c8b)
describes a close alternative with richer Git checkout and visible-process
details. Agent Preflight opts for a narrower Linux check with redacted
output and fails closed when it cannot attribute one listener.

[MIT License](LICENSE).

To reproduce the same-port IPv4/IPv6 distinction without your application,
build the executable as above and run
`python3 scripts/demo-address.py ./agent-preflight`. The demo requires Linux,
Git, Python 3, and IPv6 loopback support. It starts two synthetic processes on
the same numeric port, one per address, and issues no network request.
 .
```

Expected evidence: the CLI returns **match (exit 0)** for checkout A and **different (exit 1)** for checkout B, but a separate fixture-only HTTP request reads checkout B's dummy marker. The test binds an ephemeral IPv4 loopback port and cleans up only its own child. Agent Preflight itself still sends no HTTP request. A match is checkout evidence, not proof of a served build, document root, browser route or commit. See the [separate QA evidence checklist](docs/field-note.md#attach-evidence-before-qa-acceptance).

## 60-second quickstart (Linux)

**Version warning (Linux):** the [Homebrew tap](https://github.com/gamail767yo-a11y/homebrew-tap/blob/main/Formula/agent-preflight.rb) currently installs **v0.2.0**, not the latest stable release **v0.2.1**. Check `agent-preflight --version` before reproducing a report. For v0.2.1, use its checksum-verified Linux archive or source build below. The separate v0.3.0-preview.1 release is a prerelease, not a replacement for stable Linux.

**Homebrew on Linux (v0.2.0):**

```sh
brew install gamail767yo-a11y/tap/agent-preflight
agent-preflight --version
```

Expect `0.2.0` from the current formula, which builds the tagged source. Its listener check needs Linux `/proc`; the formula and stable release are not macOS or Windows ports.

**Already have Go 1.22+?** Use the v0.2.1 source build below. The original v0.2.0 tag has a local module name and is **not** a supported `go install …@v0.2.0` target. The v0.2.1 checkout has the canonical module path; the documented source build was verified in [CI](https://github.com/gamail767yo-a11y/agent-preflight/actions/runs/51381015929).

**No Go compiler?** Download the [v0.2.1 Linux x86-64 binary](https://github.com/gamail767yo-a11y/agent-preflight/releases/download/v0.2.1/agent-preflight-linux-x86_64.tar.gz) and [its SHA-256 file](https://github.com/gamail767yo-a11y/agent-preflight/releases/download/v0.2.1/agent-preflight-linux-x86_64.tar.gz.sha256) into an empty directory. Check it with `sha256sum -c agent-preflight-linux-x86_64.tar.gz.sha256`, then extract with `tar -xzf agent-preflight-linux-x86_64.tar.gz` and run `./agent-preflight --version`. Expect version `0.2.1`. This is a public Linux release asset, not an expiring CI artifact.

**Build from a checkout instead:**

```sh
git clone --branch v0.2.1 https://github.com/gamail767yo-a11y/agent-preflight.git
cd agent-preflight
go build -buildvcs=false -o agent-preflight ./cmd/agent-preflight
./agent-preflight --project /path/to/your/checkout --address 127.0.0.1 --port 3000 --format json
```

Replace the checkout path and port with the values for your already running server. The check is read-only and sends no HTTP request. Exit 2 is uncertainty, not permission to proceed.

[Successful push builds](https://github.com/gamail767yo-a11y/agent-preflight/actions/workflows/ci.yml) can also contain a native Linux x86-64 tar.gz and SHA-256 file under **Artifacts**. These are signed-in GitHub Actions downloads with limited retention, not registry packages. Extract the archive, verify its checksum (with `sha256sum -c`), and invoke `./agent-preflight` from the extracted directory. These stable-branch artifacts do not include macOS or Windows binaries; use the separate prerelease packages above for the scoped previews.

## Build and run

Use Linux with a normally accessible `/proc`, Git on PATH, and
[Go](https://go.dev/dl/) 1.22 or newer. The checked build toolchain is Go 1.27.5, and the project has no
third-party module dependencies. Build from the extracted source folder; `-buildvcs=false` avoids trying to stamp ancestor Git metadata into a source-archive build:

```sh
go build -buildvcs=false -o agent-preflight ./cmd/agent-preflight
./agent-preflight --project /absolute/path/to/expected-checkout --port 3000
./agent-preflight --project /absolute/path/to/expected-checkout --port 3000 --format json
./agent-preflight --project /absolute/path/to/expected-checkout --port 3000 --address ::1 --format json
```

Pass a single numeric port (1–65535), not a URL or a range. Run it on the same Linux host and in the same network namespace as your
intended server, as the same user. The project path may be a subdirectory
inside a supported Git checkout; local Git resolves it to its checkout root.
It examines exactly one literal TCP endpoint. The default is `127.0.0.1`; 
select native IPv6 with `--address ::1`. A browser may use a different one 
when you type a hostname, so pass the address from the actual bound endpoint. 
IPv4 and IPv6 checkouts can differ even on the same numeric port. On the IPv4 
path, possible IPv6 wildcard/mapped overlap still returns unknown rather than 
guessing. The explicit IPv6 path does not fall back to IPv4. No DNS, TCP connection, HTTP request, credentials or browser are
needed by the stable Linux diagnostic. It is not a remote client. In the
stable Linux source described here, macOS and Windows process lookup are not
implemented. The separate preview release above has different, explicitly
limited platform modes. Running the Linux version inside WSL can only inspect a server in its accessible Linux environment and network namespace; it is not native Windows process lookup.

### Try it without your dev server

The native tests start their own disposable loopback listener with an
OS-assigned port and use synthetic Git directories. They do not connect
to your existing services. Install Git for this fixture, then run:

```sh
GOFLAGS=-buildvcs=false go test -v -count=1 -run '^TestNativeFixture' ./...
```

The [fixture notes](fixtures/README.md) explain the controlled setup.
[Comparison notes](docs/comparison.md) show how to check the results
against independently observed listener/cwd facts using Git and `lsof`.

## Read and use the result

| Exit | JSON status | Meaning |
| --- | --- | --- |
| 0 | `match` | The one attributable listener's current directory resolves to the same supported Git checkout root. |
| 1 | `different` | The listener's current directory resolves to a different recognized Git checkout, including another linked worktree of the same repository. |
| 2 | `unknown` or invalid input | There is no supported verdict: no visible listener, a non-Git or unsupported checkout, insufficient OS evidence, ambiguous or changing listeners, or a setup/argument error. |

For scripts, use the built executable and inspect its exit code, not a
substring in text output. The Go launcher can wrap a child’s nonzero status. Normal reports go to stdout, including nonzero diagnostic results. Invalid command-line syntax writes a short usage error to stderr and does not produce a report.
JSON includes `schema_version`, `status`, `reason` and the selected
`endpoint`; it omits PID, cwd, branch, arguments and environment. Use
`--format html > preflight.html` for a local visual report.

For example, write an HTML receipt without treating a nonzero result as
permission to proceed:

```sh
if ./agent-preflight --project "$PROJECT_DIR" --port "$PORT" --format html > preflight.html; then
  printf '%s\n' 'Directory evidence matched.'
else
  printf 'Preflight did not pass (exit %s). See preflight.html or stderr.\n' "$?"
fi
```

A directory match is not proof of the branch, exact commit, serving files,
browser route, application identity, or health. A service can serve content
from a different location, rewrite requests, or change after the check.
Treat unavailable ownership or working-directory evidence as unknown,
including when Docker, an IDE, a tunnel, shared sockets or several workers
sit between you and the application. Check the launch command or
application output separately if identity or version matters.

**Before accepting a browser/QA result:** keep the tool version and preflight JSON
with the selected literal endpoint (e.g. `127.0.0.1:3000` or `[::1]:3000`).
Also attach the actual browser URL and independently obtained served-build/commit
evidence alongside the intended checkout's commit. A directory match or
`git rev-parse HEAD` in the expected checkout alone does not prove which commit
the browser is seeing. Missing or mismatched evidence should block acceptance;
do not substitute an IPv4 match for missing IPv6 evidence. These additional
details are supplied by the tester or QA workflow, not collected by the CLI.
See the [QA evidence checklist](docs/field-note.md#attach-evidence-before-qa-acceptance).

Agent Preflight does not scan port ranges, change the repository, start or
stop an existing service, kill any other process, reserve a port, or manage
server lifecycles.

## Why this exists

[Playwright's current test options](https://playwright.dev/docs/api/class-testconfig)
distinguish both loopback families, while [Vite issue #23312](https://github.com/vitejs/vite/issues/23312)
shows that a hostname can lead a client to the wrong family. That issue is
about Windows; Agent Preflight reproduces only the underlying two-address
ownership ambiguity on its **Linux** synthetic fixture, not the Windows bug.

A [December 19, 2026 Codex report](https://github.com/openai/codex/issues/69435)
described port 3000 serving the main checkout rather than a feature
worktree. That incident also involved separate lost-worktree preservation
concerns. The [request for better local server visibility](https://github.com/openai/codex/issues/42244)
describes developers manually checking listener and process information
when multiple tasks are running. These reports motivate a local ownership
check, not a claim that this tool repairs Codex, preserves uncommitted work,
or fixes preview/browser behavior.

You can inspect one server with system tools such as `lsof` or Linux
`ss` and process metadata. Agent Preflight turns a narrowly scoped check
into a reusable guard with explicit uncertainty; it does not replace those
tools or a process supervisor. [Playwright's web server configuration](https://playwright.dev/docs/test-webserver)
can launch a new server or reuse an available endpoint. This tool is a
separate preflight check when you intend to reuse an existing server, not
a readiness check. [The author's worktree-port-check write-up](https://dev.to/arthur031221/when-a-preview-port-belongs-to-the-wrong-git-worktree-1c8b)
describes a close alternative with richer Git checkout and visible-process
details. Agent Preflight opts for a narrower Linux check with redacted
output and fails closed when it cannot attribute one listener.

[MIT License](LICENSE).

To reproduce the same-port IPv4/IPv6 distinction without your application,
build the executable as above and run
`python3 scripts/demo-address.py ./agent-preflight`. The demo requires Linux,
Git, Python 3, and IPv6 loopback support. It starts two synthetic processes on
the same numeric port, one per address, and issues no network request.
