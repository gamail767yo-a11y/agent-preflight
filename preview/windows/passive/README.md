# Agent Preflight: isolated Windows proof, not a native worktree port

Status: **prototype only**. Neither this directory nor any binary has been
published, merged or installed. Existing Linux CLI and exit contract unchanged.
Native Windows collector has **not been built or executed on Windows**. No
claim about supported Windows builds, Windows security-grade ownership, speed
or native compatibility is warranted. Local portable fixtures are not Windows CI.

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

Usage proposal, **after actual Windows compiler and CI success**:

```powershell
# MSVC x64 developer PowerShell on Windows 10/11 (not executed here)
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
Do not publish the companion before native compiler/CI and review; no
distribution artifact has been made.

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

Planned native smoke (PowerShell 7; not executed):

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

## B. Optional cooperative instance response proof (not passive ownership)

`cooperative_protocol.py` is a portable, in-process protocol proposal, no
network calls and no installation. The future separately opt-in adapter has a
different trust model: an explicitly trusted developer launch/integration
provisions a fresh 256-bit app-instance secret and opaque, independently
assigned checkout and instance identifiers. The registration key is never
checked into Git, sent to the endpoint, exposed in a path, commandline, log or
report; provision with a trusted same-user launch mechanism and protected
local IPC. Trusted launcher must bind identity to a verified local checkout,
not use branch/hash labels or self-declared CWD. Actual transport, registration,
and trusted Windows path checks remain future native work.

Caller creates a cryptographically random single-use challenge, and an app
that has opted in responds with a bounded signed context for the literal
loopback endpoint, instance and checkout IDs, and challenge. The verifier
checks exact expected context, HMAC-SHA256, JSON field uniqueness and schema,
response size and types. It returns
`registered_instance_response_authenticated` only for correct signed context.
The typed report always keeps `worktree_status: unknown`; authentication
establishes possession of an explicitly provisioned key, not current OS CWD,
exclusive socket ownership, app files or branch. An application may forward a
request, be otherwise dishonest, or reuse a key; this protocol does not solve
those cases. It is not protection against a malicious same-user process that
can acquire a secret. A fresh challenge is required for every attempt and
must be consumed once by the trusted caller.

The native observer report can be displayed alongside this independent
opt-in observation. Do not combine two uncertain indicators into legacy PASS.

Tested offline on the cloud Linux Python runtime:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_cooperative_protocol.py
```

11 tests passed, including correct/fresh evidence, wrong key/instance/checkout/
port/address, replay against a fresh challenge, tamper, duplicate/extra fields,
invalid/oversize and invalid configuration. No transport test or native app
integration is claimed.

Before a real mode is shipped: explicit opt-in (active requests are different
from default read-only no-request operation); secure fresh per-launch identity
and key exchange, authenticated same-authority IPC or carefully restricted
literal loopback transport, no proxies/redirects, bounded and timed messages,
no receipt/registration side effects except approved scope, native tests on a
disposable application, rejection of stale/malformed and spoofed/forwarded
claims where detectible, and documentation of remaining limits. Do not
auto-enable this mode or count it as worktree ownership support.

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
