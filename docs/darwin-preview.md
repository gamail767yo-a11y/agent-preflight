# Experimental Darwin BSD-TCP adapter

This is an opt-in, source-only engineering preview, **not released macOS support**.
The default macOS build still reports `unsupported_platform`. Linux remains
the supported platform. Do not use the preview as an authentication, security,
or exclusive-ownership guarantee.

On a native macOS machine with a matching Apple SDK/Clang, Go and Git:

```sh
CGO_ENABLED=1 GOFLAGS='-buildvcs=false -tags=preflight_darwin_preview' go test -count=1 -v ./...
CGO_ENABLED=1 go build -tags preflight_darwin_preview -o agent-preflight-preview ./cmd/agent-preflight
```

The adapter inspects the system's BSD TCP PCB snapshot, correlates an exact
literal loopback endpoint to native socket FD identity (socket ID, PCB
generation, listening state, family and address), verifies same-effective-UID
process visibility and process start time, and checks the actual cwd vnode
against its path/device/inode. Git worktree comparison and a second observation
use the normal project logic. Duplicate candidate socket rows, shared FDs,
unknown scope, changes, unsupported layout, permission errors and incomplete
inspection return unknown rather than infer a worktree. The initial table
read may retry up to three times only on an unstable generation or insufficient
buffer; an unstable final recheck is a failure. No HTTP requests, process command
line/environment reads, privilege escalation, or process termination occur.

## Explicit limitations

- Apple libproc and the PCB layout are private, changeable SDK/kernel interfaces.
  Record lengths are validated, but compatible-looking future ABI changes
  cannot be ruled out. No ABI guarantee on untested releases/architectures.
- The BSD `net.inet.tcp.pcblist64` table does not prove absence of other
  network stacks such as userland/Skywalk flows, system forwarding,
  virtualization, proxies, or a process in a separate scope. Neither match nor
  no-listener establishes a statement about such paths. This is a BSD
  evidence preview, not a general endpoint exclusivity oracle.
- Same-UID process-list and per-process FD observations are non-atomic; the
  short FD enumeration can race with table growth. Shared FD detection and
  independent observations reduce uncertainty but do not establish complete
  atomic ownership, or a hard real-time guarantee. A change-and-back (ABA)
  across observations is outside the guarantee.
- Inability to inspect any necessary process/FD, mismatched UID, shared
  descriptors (including benign duplicates within a process), changing
  metadata, and unsupported address combinations produce an unknown result.
  A reported matching worktree is evidence at sampled times, not a promise
  that the next request is routed to that worktree.
- The IPv4 preview deliberately returns unknown when IPv6 wildcard or mapped
  scope might interfere; it does not assume v6-only from an incomplete row.
- The scan bounds table bytes, rows, enumerated PIDs/FDs and elapsed time
  between scan operations. A native kernel call can block; there is no hard
  cancellation/deadline guarantee.
- No release artifacts or default platform support should be changed until
  independent native verification on target architectures/SDKs and the
  limitations have been accepted. Never resolve an unknown by guessing from
  process names, command lines, `lsof` text, or server content.

The tests use only synthetic local Git worktrees and disposable local listener
children. TestDarwinPreviewFixture requires real native execution and 27 cases;
TestDarwinPreviewParser independently constructs 19 malformed/valid ABI-record
cases without inspecting live sockets. The ordinary Linux-only native fixture
is expected to skip on Darwin. A short build is not a substitute for native
integration evidence. The tests must not skip based on IPv6 fixture
availability.

Primary implementation references (Apple's published XNU source, not a public
ABI contract):
- https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/tcp_subr.c
- https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/in_pcblist.c
- https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/proc_info.c
