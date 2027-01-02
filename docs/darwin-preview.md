# Experimental Darwin BSD-TCP adapter

This is an opt-in engineering preview, **not general macOS support**.
Only a separately labeled cgo-tagged preview build may exercise this adapter.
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
inspection return unknown rather than infer a worktree.

The additional private `net.inet.tcp.pcblist_n` view is a **veto only**:
a consistent result cannot establish ownership, create a match, or prove that
all network providers are represented. It checks the independently selected
BSD candidate against a bounded, known record profile before and after the
FD/CWD work. Exact local address, port, family, flags, UID, opaque socket ID,
PCB generation and a separate stable socket generation must agree. Missing
or unmatched relevant rows, duplicate identity, malformed layout, inconsistent
family/state/peer data, generation changes, permission failures, or any
relevant nonzero filter/divert flags return unknown. A supplemental count
deficit is rejected unless the independently observed stable BSD table
has the same PCB and socket epochs, its entire ordered normalized prefix
matches (including unique nonzero PCB generations, nonzero socket IDs
when present, endpoint/peer and state, family, flags, type, protocol and
UID), and the number of remaining supplemental groups exactly equals the
difference in the two header counts. Reused nonzero primary identities
or generations in the suffix veto. This explains XNU's omission of
dead/stopping BSD PCBs without blindly accepting missing provider groups.
Every relevant row, including the supplemental suffix, is still checked.
No cross-stack absence or full routing claim follows from reconciliation. Known non-listening flows need valid scope and actual peer evidence
to be ignored. Global unrelated semantic rows are not interpreted as owner
identities; unknown structural records anywhere veto.

The initial acquisition may retry at most three **whole dual-view rounds**,
only on specifically typed transport/generation instability: an insufficient
snapshot buffer, an incoherent header/footer generation/count, or differing
cross-view epochs after all prefix, count and relevant-row checks passed.
An impossible/malformed footer count is terminal. A retry refreshes both the
primary BSD and supplemental views, never just the supplemental snapshot
against a stale primary inventory. A previously observed stable primary
identity (or absence) is anchored across retries; a changed candidate or
a newly appearing/disappearing listener returns `listener_changed`, not
success. Unknown provider/layout/permission, explicit scope/conflict/filter,
unexplained count or normalized prefix mismatch, owner visibility errors,
and all later/final rechecks are terminal rather than retryable.
No delay or retry is added to a consistent initial pair. An initial veto or failure is `listener_scope_unknown`; if
later evidence changes, `listener_changed` is returned. In a consistent
supplemental snapshot with no BSD row, the result is still **unknown** with
`bsd_listener_not_observed`, not a global absence claim. The tagged preview's
JSON includes the optional `evidence_scope: "darwin_bsd_tcp_preview"` marker;
text and HTML explicitly explain the BSD-only scope. Stable Linux JSON shape
and the untagged default are unchanged. No HTTP requests, process command
line/environment reads, privilege escalation, or process termination occur.

## Explicit limitations

- Apple libproc and the PCB layouts are private, changeable SDK/kernel
  interfaces. The supplemental candidate recognizes the little-endian
  pack(4) profile described by XNU 11215 and current published XNU, with
  record sizes measured on Darwin 25.4 ARM64. The runtime profile selector
  permits Darwin major versions 24 and 25 only; exact native kernel and
  SDK checks are required for each supported build. Matching sizes and version
  family do not guarantee compatible semantics. An unrecognized profile
  returns unknown.
- The BSD `net.inet.tcp.pcblist64` table does not prove absence of other
  network stacks such as userland/Skywalk flows, system forwarding,
  virtualization, proxies, or a process in a separate scope. The additional
  `pcblist_n` snapshot includes registered userland network-statistics
  providers; it is collected before the BSD lock and has no demonstrated
  atomic all-provider generation or complete-registration guarantee.
  Neither a match nor no-BSD-observation establishes a statement about other
  providers or forwarding. This remains a BSD evidence preview, not a
  general endpoint exclusivity oracle. A public Network.framework API path
  can use BSD or userland transport; API choice alone proves neither.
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
TestDarwinPreviewParser independently constructs 25 malformed/valid ABI-record
cases without inspecting live sockets. TestDarwinPreviewScopeParser compiles
the supplemental byte decoder with 119 synthetic framing, identity, veto,
release-profile and bounds assertions (including exact-prefix and provider-count reconciliation); exhaustive truncated valid-snapshot
prefixes must not produce consistency. TestDarwinPreviewInitialPairRetry checks 35 synthetic callback policy cases (round limits, refreshed primary view, terminal vetoes, identity/absence changes and stale output rejection). TestDarwinPreviewEvidenceScope guards
the explicit preview marker. TestDarwinPreviewNetworkFramework starts only
a disposable literal-loopback listener and checks its own connection
handshake, then checks that the scoped observer cannot falsely match an
unrelated worktree. This does not prove that Network.framework selected a
userland stack. A real native alternate-stack fixture must establish the
actual selected transport before new coverage claims.

The ordinary Linux-only native fixture is expected to skip on Darwin. A short
build is not a substitute for native integration evidence. The tests must
not skip based on IPv6 fixture availability. Publish a preview package only
after native hosted tests pass on its exact source tree and target OS/architecture
and independent review is complete. Parser/portable execution cannot certify
the private Darwin ABI.

Primary implementation references (Apple's published XNU source, not a public
ABI contract):
- https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/tcp_subr.c
- https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/in_pcblist.c
- https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/proc_info.c
- https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.1.10/bsd/netinet/in_pcb.h
- https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.1.10/bsd/sys/socketvar.h
- https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.1.10/bsd/netinet/tcp_var.h
- https://developer.apple.com/forums/thread/840808 (Apple DTS explanation of Network.framework transport selection)
