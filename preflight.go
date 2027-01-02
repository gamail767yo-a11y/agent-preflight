package preflight

type Status string

const (
	StatusMatch     Status = "match"
	StatusDifferent Status = "different"
	StatusUnknown   Status = "unknown"
)

// Result deliberately has no paths or process identifiers.
type Result struct {
	Status  Status
	Reason  string
	Port    int
	Address string
}

func (r Result) ExitCode() int {
	switch r.Status {
	case StatusMatch:
		return 0
	case StatusDifferent:
		return 1
	default:
		return 2
	}
}

type listenerObservation struct {
	pid   int
	uid   uint32
	inode uint64
	start uint64
	cwd   string
	// Native adapters may provide additional identity evidence. Linux leaves these zero.
	socketGeneration uint64
	scopeGeneration  uint64
	cwdDevice        uint64
	cwdInode         uint64
}

type probeFunc func(int) (listenerObservation, string)

// Check compares the local listener's worktree, not its HTTP content, build, or framework.
const IPv4Loopback = "127.0.0.1"
const IPv6Loopback = "::1"

// Check preserves the default IPv4 endpoint for existing callers.
func Check(project string, port int) Result {
	return CheckAddress(project, IPv4Loopback, port)
}

// CheckAddress observes one of the two exact literal loopback addresses. It never resolves a hostname.
func CheckAddress(project, address string, port int) Result {
	if address != IPv4Loopback && address != IPv6Loopback {
		return Result{Status: StatusUnknown, Reason: "invalid_input", Port: port}
	}
	result := checkPlatformWith(project, port, passivePlatformSupported, ResolveWorktree, CompareWorktrees, func(port int) (listenerObservation, string) {
		return probeListenerAddress(port, address)
	})
	result.Address = address
	return result
}

// checkPlatformWith leaves the supported-platform path and its ordering intact.
// An unsupported build must not resolve even an otherwise valid project path:
// Windows UNC and mapped paths, for example, may trigger remote filesystem access.
func checkPlatformWith(project string, port int, supported bool,
	resolve func(string) (Worktree, error), compare func(Worktree, string) (Status, string),
	probe probeFunc,
) Result {
	if supported {
		return checkWith(project, port, resolve, compare, probe)
	}
	reason := "unsupported_platform"
	if project == "" || port < 1 || port > 65535 {
		reason = "invalid_input"
	}
	return Result{Status: StatusUnknown, Reason: reason, Port: port}
}

func checkWith(project string, port int, resolve func(string) (Worktree, error),
	compare func(Worktree, string) (Status, string), probe probeFunc,
) Result {
	unknown := func(reason string) Result { return Result{Status: StatusUnknown, Reason: reason, Port: port} }
	if project == "" || port < 1 || port > 65535 {
		return unknown("invalid_input")
	}

	expected, err := resolve(project)
	if err != nil {
		return unknown("project_unknown")
	}

	first, why := probe(port)
	if why != "" {
		return unknown(why)
	}
	if first.cwd == "" || first.pid < 1 || first.inode == 0 {
		return unknown("listener_owner_unknown")
	}
	status, reason := compare(expected, first.cwd)
	if status != StatusMatch && status != StatusDifferent {
		return unknown("listener_worktree_unknown")
	}
	// Reject apparent positives or mismatches if the inode/owner/starttime/cwd changed during classification.
	last, why := probe(port)
	if why != "" || last != first {
		return unknown("listener_changed")
	}
	if status == StatusMatch {
		reason = "same_worktree"
	} else {
		reason = "different_worktree"
	}
	return Result{Status: status, Reason: reason, Port: port}
}
