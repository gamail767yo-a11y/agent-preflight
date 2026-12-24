# Cooperative application-identity preview (Windows/macOS/Linux candidate)

This optional, dependency-free Python 3.11+ companion is a separate **active**
check for a developer-owned, explicitly instrumented HTTP application. It uses
a fresh cryptographically random challenge over an exact loopback endpoint and
a key provisioned by a trusted launcher. It does not modify the legacy Linux
Agent Preflight command, does not inspect arbitrary Windows processes, and
never reports its passive worktree result as match/PASS.

## Try the disposable self-contained app

From this directory, with Python 3.11 or later:

```text
python -B demo_registered.py
python -B demo_registered.py --ipv6
python -B -m unittest discover -v
```

The demo binds only a temporary OS-selected port on literal IPv4 or IPv6
loopback. It runs the verifier in a separate subprocess and sends the
registration through its private standard input. The same listener also
serves a simple test-owned application page. It closes all sockets on exit.
This demo does not use Git, connect to the internet, or access existing dev
servers. The implementation was exercised on Linux and, at source commit
[`b010d8b`](https://github.com/gamail767yo-a11y/agent-preflight/commit/b010d8b945cf98497838c0cadc059d487b44bd22),
both native Windows x64 and ARM64 under CPython 3.13
([push CI](https://github.com/gamail767yo-a11y/agent-preflight/actions/runs/51616707744),
[PR CI](https://github.com/gamail767yo-a11y/agent-preflight/actions/runs/51616717004)).
The documented minimum is Python 3.11; that version and macOS runtime coverage
are not established by those Windows runs. There is no dependency on PowerShell,
Visual Studio, Go, pip packages or administrator permissions for this source preview.

For a separate Windows-only opt-in check of a bundled child launched from an
explicit physical local NTFS Git root, see [Trusted launcher](TRUSTED-LAUNCHER.md).
It returns a different evidence type and exit code, not passive OS ownership.

The verifier's **exit code 3** denotes a verified registered-app response.
Exit 2 means unknown, including invalid input, unsupported/missing transport,
incorrect identity, replay, timeout or malformed response. It never returns
legacy success 0. In a shell that expects zero for command success, treat
3 only as this distinct evidence type, not as passive worktree success.
The output schema is separate and contains:

```json
{
  "diagnostic_schema_version": 1,
  "evidence_kind": "cooperative_application_response",
  "worktree_status": "unknown",
  "attestation_status": "registered_instance_response_authenticated",
  "reason": "valid_expected_challenge_response"
}
```

## Use in an explicitly opted-in application

The trusted launcher must obtain a **trusted, independently established**
checkout label (opaque 128-bit lowercase hex), generate a fresh 128-bit
instance ID and 256-bit key per launch, and deliver them privately to the
application and checker. The demo generates opaque labels without attempting
physical Git identity. A production launcher must validate the physical
checkout before assigning/reusing its label, and ensure the app genuinely
starts from that checkout. Do not derive credentials from public path/PID or
from a value returned by the endpoint. The key is never printed, placed on
a command line or persisted by the preview. Protect subprocess input and
launcher memory; a production implementation must explicitly define local
credential ACL/audience and lifecycle. Python cannot guarantee memory erasure.

Register literal `127.0.0.1` or `::1`, port, checkout and instance IDs, and key
with `cooperative_http.Registration`. Implement the same challenge endpoint
as `make_handler()` **inside the intended application's actual HTTP listener**,
not in a separate health server on a different listener. Its GET path is
`/.well-known/agent-preflight/v1/<64 lowercase hex challenge>`. It signs exactly
the configured context and challenge with HMAC-SHA256. The sample handler
validates exact local bind address, port and Host, excludes wildcard listeners,
returns strict JSON with Content-Length and no-store, and disables default
request logging. The sample HTTP server has a standard per-socket timeout,
not an aggregate request lifetime/header limit or production hardening. A real
framework adapter must bound inbound request lifetime and volume independently
and reject ambiguous HTTP framing. Other framework adapters are unimplemented.

For explicit verifier CLI invocation, feed a complete configuration JSON object
through a private launcher-created stdin pipe (schema only, do not paste real
credentials into a shell/history):

```text
{
  "address": "127.0.0.1",
  "port": 3000,
  "checkout_id": "<32 lowercase hex characters>",
  "instance_id": "<32 lowercase hex characters>",
  "key": "<64 lowercase hex characters>"
}
```

Run `python -B check_registered.py` as the intended subprocess. The launcher
must close the private input pipe after writing the configuration. Missing
output, interpreter/import error or OS process failure is not a verified result;
treat it as unknown, never a worktree mismatch. The checker
constructs its own challenge, uses direct numeric loopback sockets only,
ignores proxies, follows no redirects, permits no compression or chunked
content, bounds memory and enforces a two-second total network deadline.
Do not use it against an arbitrary service without explicit opt-in: unlike
ordinary passive Agent Preflight, this check sends a request which a service
could process in application-defined ways.

## Threat model and remaining work

This proves that a response arriving via the chosen local endpoint was
authenticated under a trusted registration's unique key for the expected
label, instance and challenge. It can detect accidental stale/wrong app
registration and a recorded response replayed against a new random
challenge. It is useful when the relevant development servers integrate the
same narrowly scoped contract.

It **cannot** prove an arbitrary process's current OS working directory,
physical Git checkout, exclusive socket ownership, serving semantics,
non-proxying, freedom from compromised launchers, or resistance to a
same-user attacker who steals the key or relays challenges to the genuine
app. It is intentionally not a privilege/security boundary. A compromised,
untrusted or merely misconfigured app may sign arbitrary challenges or run
with an incorrect checkout; the authenticated label must never be upgraded
to OS worktree ownership. The standalone low-level `verify(raw,...,challenge)`
is stateless and only says that a provided challenge matches: callers must
not reuse a challenge or claim freshness merely because verification works.
The transport-facing `check(reg)` owns the new random challenge and makes
exactly one request. No background monitoring, process injection, or fallback
to weaker evidence occurs.

Execute only from a trusted installation directory using a known Python
interpreter and trusted module search path; arbitrary project-controlled
files/environment can alter runtime behavior. Keep independent review and native
CI on every newly claimed source commit, with real IPv4/IPv6 fixtures and no
silent skips. No macOS runtime claim from the Windows results; remaining gates:
integration with a real explicitly opted-in development server; reviewed
trusted checkout labeling/secret provisioning; preserve Linux regression
suite. The separate passive Windows prototype and WSL same-namespace option
remain independent and cannot be upgraded by this companion.
