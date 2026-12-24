# Trusted launched child checkout-context (Windows, constrained candidate)

This is a separate opt-in control for a **bundled trusted, disposable Python
HTTP child** launched from an explicitly trusted local Git repository root.
It does not inspect arbitrary already-running dev servers or prove OS-wide
socket exclusivity; it does not alter Agent Preflight's default unknown on
native Windows. Python 3.11+, local NTFS and a trusted installed Git required.

At source commit [`b010d8b`](https://github.com/gamail767yo-a11y/agent-preflight/commit/b010d8b945cf98497838c0cadc059d487b44bd22),
CPython 3.13 on both native Windows x64 and ARM64 completed the 32 portable and
8 native NTFS fixtures, with explicit IPv4/IPv6 trusted-child exit4 and
non-Git exit2 checks ([push CI](https://github.com/gamail767yo-a11y/agent-preflight/actions/runs/51616707744),
[PR CI](https://github.com/gamail767yo-a11y/agent-preflight/actions/runs/51616717004)).
This evidence covers the restricted bundled child, not arbitrary Windows dev
servers or all machine/filesystem/Python versions. Native CI is required for
subsequent source versions and newly claimed environments.

## Start on Windows

Use a trusted native CPython 3.13 interpreter (documented minimum 3.11, not
established by the above runs), trusted local Git for Windows, and a fixed
local NTFS Git **root**. The absolute Git executable's parent also must be
on supported local NTFS; mapped/UNC/device/reparse or unsupported paths fail
closed. No pip dependencies, build tool, driver or administrative privileges
are needed. The source bundle contains Python source, tests and license, not
an installer or EXE. Verify its SHA-256 against the published checksum,
extract to a trusted directory and keep all scripts together. Alternatively
use the exact reviewed repository tag/commit's `preview/windows/cooperative`
folder. Run only against an explicitly trusted checkout, using a trusted
interpreter and installation directory. Example from the extracted folder:

    python -E -s -S -B trusted_launch.py --project C:\Example\Repo --git "C:\Program Files\Git\cmd\git.exe"
    python -E -s -S -B trusted_launch.py --project C:\Example\Repo --git "C:\Program Files\Git\cmd\git.exe" --ipv6
    python -B -m unittest discover -v
    python -B native_trusted_test.py --git "C:\Program Files\Git\cmd\git.exe"

The last command is a test suite for a disposable test host, with TEMP/TMP
on fixed local NTFS. It creates test-owned directories and a junction; it
is not required for normal launcher use. The first two commands make a
bundled temporary HTTP child, not a diagnostic of an already running server.

Exit 4 means `trusted_child_checkout_context_authenticated` only; exit 2
means unknown. It always emits `worktree_status: unknown` and distinct
`evidence_kind: trusted_cooperative_child_context`, never legacy 0/1. Missing
output, Python/import errors, unexpected process failure count as unknown.

## Evidence and boundaries

The trusted launcher opens the explicit **root itself** in normal absolute
local drive-letter form, rejecting UNC/device paths, mapped/substituted drives,
reparse-point components, alternate streams, ambiguous DOS spellings and
non-NTFS volumes. It opens each component with documented Win32 directory
handles and OPEN_REPARSE_POINT, checks actual handle attributes, final volume
GUID path and NTFS type, retains directory handles and compares volume+128-bit
file ID on reopened root before/after the proof. It restricts the Git executable
location to an explicitly supplied trusted git.exe under a validated local
parent directory. A read-only Git rev-parse confirms the supplied directory is
the physical root, not merely inside a worktree; Git's stdout is consumed only
internally. Caller Git overrides are stripped; only trusted repository/Git
installation permitted (Git config/includes are not a security boundary).
Root and interpreter must not be controlled by an adversary. No hostile
ancestor mutation guarantee: Win32 absolute per-component opens are not an
atomic handle-relative traversal, paths/aliases can race, and OS network or
filesystem redirection is outside this narrowed proof. Unknown on any
unsupported/unstable/denied path observation. No remote path probing intended.

The launcher creates a new bundled child using explicit CWD and private stdin
pipe registration (key, expected physical ID, instance ID, endpoint family).
The standard subprocess object retains the native process handle; check liveness
before/after the response, require a private pipe completion message and normal
exit after explicit acknowledgement. Only the known disposable child created
by this check may be cleaned up. Cleanup errors or blocked readers yield typed
unknown; the caller never waits indefinitely for buffered stdout close. Keys and
raw file IDs never enter argv, env,
files, stdout or report. Child opens its actual current directory and requires
physical identity equality, binds a literal IPv4/IPv6 loopback ephemeral port,
sets SO_EXCLUSIVEADDRUSE before bind and disables socket reuse options to reject
accidental competing binds, checks actual socket getsockname, SO_ACCEPTCONN
and exclusive-bind option, signs fresh challenge
only after rechecking own physical CWD and listening socket before and after
response generation. The signed checkout label is a domain-separated keyed
commitment to exact 24-byte FileIdInfo measurement, not a raw path/ID and not a
caller-supplied claim. The inherited transport is direct exact literal loopback,
no DNS/proxy/redirect, response size and time bounded. The child and registration
are trusted as part of this contract. No arbitrary framework integration yet.

No protection from dishonest/compromised child or launcher, stolen key, same-user
adversary, forwarding/relay, descriptor sharing, or unobservable changes between
checks. Physical checkout root at those observations is not proof of what
content an application actually serves. Do not use this as a security boundary
or as evidence of arbitrary passive OS worktree ownership. Default worktree
status remains unknown. Do not install automatically or enable for an arbitrary
server: this is an active check of a purpose-built app.

Primary docs: [CreateFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew),
[GetFileInformationByHandleEx](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfileinformationbyhandleex),
[FILE_ID_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_info),
[GetFinalPathNameByHandleW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfinalpathnamebyhandlew),
[GetVolumeInformationByHandleW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getvolumeinformationbyhandlew),
[QueryDosDeviceW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-querydosdevicew),
[getsockname](https://learn.microsoft.com/en-us/windows/win32/api/winsock/nf-winsock-getsockname).

## Tests

Linux: 32/32 portable tests (nine additional path grammar, keyed-ID commitment,
registration framing, proof guard before/after, cleanup failure, exclusive bind flags, typed output and unsupported
platform tests; previous 23 real loopback/protocol tests preserved). Windows-only
native fixture runs eight tests: actual NTFS directory ID identity/difference,
IPv4+IPv6 authenticated trusted child, wrong CWD/not-root, exclusive bind collision, terminated child, root replacement,
junction rejection, CLI success/unknown. It uses only disposable local Git roots,
no user repository modifications, and refuses to silently skip native tests.
Both native Windows architectures passed these eight tests for b010d8b as
linked above; do not transfer that result to a changed source revision or
unverified archive. Remaining coverage gates include relay limitations, actual
framework integration, more local filesystem race and denied-handle fixtures.
