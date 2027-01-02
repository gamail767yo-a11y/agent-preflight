# Agent Preflight: isolated Windows proof, not a native worktree port

Status: **limited native engineering preview, not a Windows worktree port**.
The existing Linux CLI and exit contract are unchanged. On source commit
[`b010d8b`](https://github.com/gamail767yo-a11y/agent-preflight/commit/b010d8b945cf98497838c0cadc059d487b44bd22),
both native Windows x64 and ARM64 hosted jobs compiled the companion using
MSVC 14.52.37025 and Windows SDK 10.0.26100.0 with /W4 /WX, passed the
46 classifier assertions, and exercised the extracted native executable
against four test-owned listener probes plus invalid input. This is specific
preview evidence, not a claim about general passive worktree ownership,
performance, arbitrary process CWD, all Windows versions or all network stacks.
New versioned packages require matching native CI and review.

## Why the passive Linux check cannot be faithfully replicated here

The existing Go check in agent-preflight resolves the expected physical Git
worktree, inspects one literal loopback listener, demands a unique inspectable
same-user process holding the socket inode, observes stable process generation
and current working directory, compares physical worktrees and observes again.
The Windows stub currently returns unknown. [Current repository](https://github.com/gamail767yo-a11y/agent-preflight).

Documented Windows [MIB_TCPROW_OWNER_PID](https://learn.microsoft.com/en-us/windows/win32/api/tcpmib/ns-tcpmib-mib_tcprow_owner_pid)
and [MIB_TCP6ROW_OWNER_PID](https://learn.microsoft.com/en-us/windows/win32/api/tcpmib/ns-tcpmib-mib_tcp6row_owner_pid)
report the PID associated with the original context-bind operation. Microsoft
documents [shared sockets](https://learn.microsoft.com/en-us/windows/win32/winsock/shared-sockets-2):
a different process can use the same underlying socket, which survives until
its final reference closes. [SO_EXCLUSIVEADDRUSE](https://learn.microsoft.com/en-us/windows/win32/winsock/so-exclusiveaddruse)
prevents competing bind operations but does not establish that sharing is absent.
There is no safe documented generic command line or Win32 process CWD accessor:
[GetCurrentDirectory](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getcurrentdirectory)
is process-local, and [Win32_Process](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-process)
contains executable path/commandline, not live CWD. A process handle,
[GetProcessTimes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes)
and user SID can help identify a process generation, not prove its current
socket ownership/CWD. Do not use remote PEB offsets, reading another process's
memory, debugger, hooks, privileged service/kernel driver, forced process
control, commandline proxy or parent directory inference. The existing portable
Git/path resolver is also not sufficient proof of strictly local Windows paths:
UNC, network drives, junctions, share targets and file IDs need a native audit.

## A. Native read-only table diagnostic (limited but honest)

`observe-windows.c` is a separate tool, not the default CLI. It queries the
documented [GetExtendedTcpTable](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable)
for AF_INET and AF_INET6 listener owner-PID tables, twice. It uses SDK
`offsetof`/`sizeof` for table and record padding, bounded buffers and retries,
loads the DLL only from System32, and filters in memory to one literal endpoint.
It does not call other processes, inspect a Git path, send data or connect to the
listener. Only the chosen endpoint and allowlisted reason are rendered. PID is
used internally for change detection of the exact binding-context row, not
printed. No process identifiers, paths, or raw table output are leaked.

Build the separate preview in a matching Windows SDK developer PowerShell:

```powershell
# MSVC compiler targeting the verified native x64 or ARM64 runner
cl /nologo /W4 /WX /std:c11 /O2 /D_WIN32_WINNT=0x0A00 observe-windows.c classify.c /Fe:listener-observe.exe
.\listener-observe.exe 127.0.0.1 3000
# Explicit IPv6 loopback, not hostname or mapped fallback
.\listener-observe.exe ::1 3000
```

All observations intentionally exit **2**; a caller cannot mistake this
companion for the legacy worktree pass. Its JSON has a different evidence-kind
and schema name, and `worktree_status` is always `unknown`. Consecutive
observations are non-atomic. Even an identical aggregate PID does not prove
process generation, exclusive ownership or uninterrupted socket lifetime.
A possible wildcard/mapped overlap is ambiguous, partial/failed table
collection or unexpected pertinent state is unknown. `no_visible_listener`
means no pertinent row in both accessible snapshots, not proof a port is free.
CI creates separately labeled preview archives. A public distribution must use the exact reviewed source and tested package; see the scoped release notes for actual availability.

Local executable test (Linux GCC only):

```sh
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic classify.c test-classify.c -o classifier-test
./classifier-test
gcc -std=c11 -O1 -g -fsanitize=undefined -fno-omit-frame-pointer -Wall -Wextra -Werror -pedantic classify.c test-classify.c -o classifier-ubsan-test
./classifier-ubsan-test
```

Both commands completed successfully: 34 assertion sites, 46 evaluated
assertions in each run; model cases include exact IPv4, exact IPv6, strict
loopback and ports, duplicate rows, changed binder/context, missing tables,
malformed row state/scope, zero binder, wildcard/mapped, other endpoint,
bounds/overflow, every reason exit code 2. This validates classification,
not native collection or Windows runtime.

Native smoke (PowerShell 7; passed on both hosted architectures for b010d8b):

```powershell
pwsh -NoProfile -File .\native-smoke.ps1 -Exe .\listener-observe.exe
```

Runs only disposable in-process listeners at OS-chosen port, then same-port
IPv4/IPv6, wildcard, invalid argument. No client connects to any listening
socket; it must never return a legacy match. A native test failure blocks any
native feature claim. Expand native tests to duplicated/shared descriptors
(the result must remain unknown), context bind PID reuse/exiting, denied
visibility, duplicate bindings, v6 mapped/wildcard, malformed state, and
collect cancellation/buffer changes. Do not run on user services. Test the
library/loader on Windows, including project-controlled DLL lookup regression
and privacy canaries before publishing a binary.

The mandatory preview release CI includes a separate benign loader/privacy
gate on both native architectures. It builds a test-only DLL which returns
an ordinary API error if incorrectly selected, places copies only in an
owned disposable project CWD and child-only PATH, and checks the clean,
checksum-verified extracted observer against selected and unrelated IPv4/IPv6
listeners. It also requires the exact allowlisted JSON report and fixed
redacted invalid-input error, with no echoed project/environment canary.
This verifies the measured clean-installation CWD/PATH behavior, not every
Windows loader configuration or a compromised installation. The canary DLL is
never distributed.

## B. Separate optional cooperative previews (not passive ownership)

The response-only application attestation and trusted-child launcher now live
in a separate source package, not in this passive collector. See
[cooperative response README](../cooperative/README.md) and
[trusted local Windows launcher](../cooperative/TRUSTED-LAUNCHER.md).
If reading this file from the extracted observer archive, these separate
source package documents are also available through the repository and
[release page](https://github.com/gamail767yo-a11y/agent-preflight/releases).
Both require explicit opt-in; active loopback requests to a trusted,
purpose-built app are different from this passive table observation.

Response-only attestation uses a distinct exit 3. Trusted local child context
uses a distinct exit 4. Both always report worktree unknown, and invalid or
insufficient evidence returns 2. Do not treat two uncertain observations
as a legacy worktree success. These modes cannot certify arbitrary processes,
dishonest applications, a malicious same-user process or exclusive socket
ownership. Never create an automatic active fallback from this collector.

## C. Immediate WSL route

The present Linux binary can investigate a normally accessible Linux procfs
listener in its own WSL Linux environment and the same network namespace as
the intended Linux server. This is also accurately described in the current
README. [WSL networking docs](https://learn.microsoft.com/en-us/windows/wsl/networking)
explain that Windows localhost can be forwarded to WSL2 or use mirrored
networking; a Windows endpoint that happens to respond through those modes
does not establish a Linux listener or native Windows process CWD.

For a dev server intentionally started inside WSL, install the GitHub Linux
binary or build v0.2.1 in that distro; from that same Linux network namespace,
run the existing exact loopback command with the corresponding Linux project
path. Run the existing native two-listener fixture in that environment to
verify support rather than asserting all WSL configurations work. Do not
install/change WSL automatically and do not expose host processes or settings.
