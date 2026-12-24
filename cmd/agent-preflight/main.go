package main

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/gamail767yo-a11y/agent-preflight"
)

const version = "0.3.0-preview.1"

const help = `Agent Preflight ` + version + `
Usage: agent-preflight --project PATH --port N [--address 127.0.0.1|::1] [--format text|json|html]

Compare one same-user local TCP listener at 127.0.0.1:N (default) or [::1]:N.
No network requests, port scans, command lines, environment reads, or process changes.
Exit: 0 same worktree; 1 different worktree; 2 unknown or invalid.
`

type options struct {
	project string
	port    int
	format  string
	address string
	mode    string
}

func parseArgs(args []string) (options, bool) {
	if len(args) == 1 {
		switch args[0] {
		case "--help", "-h":
			return options{mode: "help"}, true
		case "--version":
			return options{mode: "version"}, true
		}
	}
	var out options
	if len(args) < 4 || len(args) > 8 || len(args)%2 != 0 {
		return out, false
	}
	for i := 0; i < len(args); i += 2 {
		key, value := args[i], args[i+1]
		switch key {
		case "--project":
			if out.project != "" || value == "" || strings.HasPrefix(value, "-") {
				return out, false
			}
			out.project = value
		case "--port":
			if out.port != 0 || value == "" || len(value) > 5 {
				return out, false
			}
			for _, d := range value {
				if d < '0' || d > '9' {
					return out, false
				}
			}
			p, err := strconv.Atoi(value)
			if err != nil || p < 1 || p > 65535 {
				return out, false
			}
			out.port = p
		case "--address":
			if out.address != "" || (value != preflight.IPv4Loopback && value != preflight.IPv6Loopback) {
				return out, false
			}
			out.address = value
		case "--format":
			if out.format != "" || (value != "text" && value != "json" && value != "html") {
				return out, false
			}
			out.format = value
		default:
			return out, false
		}
	}
	if out.project == "" || out.port == 0 {
		return out, false
	}
	if out.address == "" {
		out.address = preflight.IPv4Loopback
	}
	if out.format == "" {
		out.format = "text"
	}
	return out, true
}

func run(args []string, stdout, stderr io.Writer, check func(string, string, int) preflight.Result) int {
	opts, ok := parseArgs(args)
	if !ok {
		fmt.Fprintln(stderr, "Invalid arguments. Use --help for a local project and one TCP port.")
		return 2
	}
	switch opts.mode {
	case "help":
		if _, err := io.WriteString(stdout, help); err != nil {
			return 2
		}
		return 0
	case "version":
		if _, err := io.WriteString(stdout, version+"\n"); err != nil {
			return 2
		}
		return 0
	}
	result := check(opts.project, opts.address, opts.port)
	if err := preflight.Render(stdout, result, opts.format); err != nil {
		fmt.Fprintln(stderr, "Could not write the preflight report.")
		return 2
	}
	return result.ExitCode()
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, preflight.CheckAddress)) }
