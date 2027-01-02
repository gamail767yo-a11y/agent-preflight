# Agent Preflight 0.3.0-preview.1 — packages and usage

**Preview, not an automatic upgrade or a general cross-platform worktree
guarantee.** The stable v0.2.1 release and Homebrew formula remain available
on their existing Linux-only paths. Check [GitHub Releases](https://github.com/gamail767yo-a11y/agent-preflight/releases)
for actually published files and their checksums. A CI artifact alone is not a
public release. These versioned filenames describe the intended package
outputs of this source revision, not a guarantee that a prerelease is published.

| Platform | Versioned package | Capability and result |
| --- | --- | --- |
| Linux x86-64 | agent-preflight-v0.3.0-preview.1-linux-x86_64.tar.gz | Existing passive same-user local listener / checkout check, exit 0/1/2. |
| macOS Intel | agent-preflight-v0.3.0-preview.1-darwin-amd64-bsd-preview.zip | Explicit cgo-tagged BSD TCP evidence preview, exit 0/1/2; report scope marked. |
| macOS Apple Silicon | agent-preflight-v0.3.0-preview.1-darwin-arm64-bsd-preview.zip | Same limited preview, native ARM64. |
| Windows x64 | listener-observe-v0.3.0-preview.1-windows-amd64-preview.zip | Distinct passive TCP-table observation, always exit 2. No OS worktree verdict. |
| Windows ARM64 | listener-observe-v0.3.0-preview.1-windows-arm64-preview.zip | Same distinct native TCP-table observation. |
| Windows x64/ARM64 | agent-preflight-v0.3.0-preview.1-windows-cooperative-preview.zip | Explicit application/child demo source, Python stdlib (native 3.13 testing); response-only authentication exit 3, trusted child context exit 4, unknown exit 2. Worktree always unknown. |

No Linux ARM64 package is described here. Cross-compilation alone is not
native verification. Never interpret a Windows 3/4 report as legacy success.
Never infer host listener identity across WSL/Docker/VM forwarding. No probe
guarantees which content a server serves or what will listen next.

## Linux

Use a local x86-64 Linux host, local Git, normally accessible same-user procfs,
and the same network namespace as the dev server. Download the specific release
archive and its matching published SHA-256 file into a new directory, then:

```sh
sha256sum -c agent-preflight-v0.3.0-preview.1-linux-x86_64.tar.gz.sha256
tar -xzf agent-preflight-v0.3.0-preview.1-linux-x86_64.tar.gz
./agent-preflight --version
./agent-preflight --project /absolute/path/to/checkout --port 3000 --format json
./agent-preflight --project /absolute/path/to/checkout --port 3000 --address ::1 --format json
```

The version must be 0.3.0-preview.1. Exit 0 indicates the observed same
worktree, 1 different, 2 unknown/invalid. No connection or HTTP request is
sent to the listener. To build from this source instead, use Go and Git:

```sh
go build -trimpath -buildvcs=false -o agent-preflight ./cmd/agent-preflight
```

## Explicit Darwin BSD preview

Ordinary untagged builds remain unsupported. Running an already-built
binary requires a compatible OS/kernel and local Git; Go and native Apple
SDK/Clang are needed when building from source, not for using a verified
binary. Only native combinations described by the Darwin preview limitations
in the source and corresponding release evidence are in scope. Use the
appropriate ZIP for your CPU (arm64 example; use amd64 on Intel):

```sh
shasum -a 256 agent-preflight-v0.3.0-preview.1-darwin-arm64-bsd-preview.zip
unzip agent-preflight-v0.3.0-preview.1-darwin-arm64-bsd-preview.zip
./agent-preflight-darwin-preview --version
./agent-preflight-darwin-preview --project /absolute/path/to/checkout --port 3000 --format json
```

Compare the hash with the published checksum before extracting/running.
The executable reports 0.3.0-preview.1 and a report carries
`evidence_scope: "darwin_bsd_tcp_preview"`. No BSD observation is not a
proof that a port is free. Rejected/changed/incomplete evidence is unknown
rather than guessed. This is not a security boundary.

A local source build avoids depending on any downloaded Mach-O's signing
status:

```sh
CGO_ENABLED=1 go build -trimpath -buildvcs=false -tags preflight_darwin_preview -o agent-preflight-darwin-preview ./cmd/agent-preflight
```

Consult release notes for actual signing/notarization status; a SHA-256
checksum is not a Developer ID signature. If macOS blocks a preview
binary, use the verified source build route instead of disabling protections.

## Windows native observation only

Ordinary Go CLI is unsupported on Windows. The separately named SDK-built
observer returns an allowlisted observation of the binding table; unknown
worktree and exit 2 are deliberate, even for a successfully observed
binding. There is no request to the listener and no process CWD inference.

In PowerShell, select architecture (x64 example), compare the computed hash
with the published checksum and extract in a fresh directory:

```powershell
Get-FileHash -Algorithm SHA256 .\listener-observe-v0.3.0-preview.1-windows-amd64-preview.zip
Expand-Archive -LiteralPath .\listener-observe-v0.3.0-preview.1-windows-amd64-preview.zip -DestinationPath .\observer-preview
.\observer-preview\listener-observe.exe 127.0.0.1 3000
.\observer-preview\listener-observe.exe ::1 3000
```

See [observer details and limits](../preview/windows/passive/README.md).
Do not disable SmartScreen, Defender or other OS security protections; consult
the release notes for actual signing status. The ZIP file carries release and
platform metadata through its versioned package name and checksums rather
than a Go CLI version flag.

## Windows explicit cooperative application / trusted child

These are opt-in active localhost checks, not passive process ownership.
Extract the versioned source ZIP after comparing its checksum. Python 3.13
is used for native testing; no third-party Python dependencies. For the
trusted launcher, use a trusted absolute Git executable and a strictly
local fixed NTFS Git root (not UNC, mapped/remote drive, ReFS or junction).
Run from the extracted cooperative directory:

```powershell
python -B demo_registered.py
python -B demo_registered.py --ipv6
$git = (Get-Command git.exe -CommandType Application | Select-Object -First 1).Source
python -E -s -S -B trusted_launch.py --project 'C:\absolute\local\git-root' --git $git
python -E -s -S -B trusted_launch.py --project 'C:\absolute\local\git-root' --git $git --ipv6
```

Replace the example root with a real explicitly trusted local NTFS repository.
The first two commands start only demo instances and return exit 3 with
authenticated response and worktree unknown. The latter commands launch a
purpose-built trusted child and return exit 4 with sampled physical root and
child listener context, worktree unknown. They do not discover or inspect an
arbitrary already-running application. Invalid, inaccessible or inconsistent
registration returns exit 2; do not pass keys through command arguments, logs
or Git. See [cooperative contract](../preview/windows/cooperative/README.md)
and [trusted launcher constraints](../preview/windows/cooperative/TRUSTED-LAUNCHER.md).
For real app integration the app must opt in to trusted registration; no
arbitrary external server contact or automatic service installation is provided.

For every package, only actual published release notes and matching native CI
evidence establish the tested OS/build/architecture. Preview artifacts do not
replace the existing stable Linux release.
