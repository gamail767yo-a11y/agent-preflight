//go:build linux

package preflight

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const passivePlatformSupported = true
const passiveReportScope = ""

const (
	maxTableBytes = 2 * 1024 * 1024
	maxTableRows  = 24_000
	maxProcesses  = 16_384
	maxFDEntries  = 120_000
	maxStatBytes  = 4096
)

var errProc = errors.New("incomplete local process metadata")

type socketRow struct {
	uid      uint32
	inode    uint64
	possible bool // IPv6 wildcard/mapped may cover IPv4, but we do not prove that.
}

// Linux prints IP /proc TCP addresses as native-endian 32-bit words.
func address(raw string, ipv6 bool) (netip.Addr, bool) {
	n := 4
	if ipv6 {
		n = 16
	}
	var data [16]byte
	if len(raw) != n*2 {
		return netip.Addr{}, false
	}
	for i := 0; i < n; i += 4 {
		word, err := strconv.ParseUint(raw[i*2:i*2+8], 16, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		binary.NativeEndian.PutUint32(data[i:i+4], uint32(word))
	}
	if ipv6 {
		return netip.AddrFrom16(data), true
	}
	return netip.AddrFrom4([4]byte{data[0], data[1], data[2], data[3]}), true
}

var loopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})

func tcpRows(input io.Reader, port int, ipv6 bool) ([]socketRow, error) {
	return tcpRowsFor(input, port, ipv6, false)
}

func tcpRowsFor(input io.Reader, port int, ipv6 bool, targetIPv6 bool) ([]socketRow, error) {
	bounded := &io.LimitedReader{R: input, N: maxTableBytes + 1}
	scanner := bufio.NewScanner(bounded)
	scanner.Buffer(make([]byte, 1024), 4096)
	if !scanner.Scan() || !strings.Contains(scanner.Text(), "local_address") {
		return nil, errProc
	}
	var hits []socketRow
	for i := 0; scanner.Scan(); i++ {
		if i >= maxTableRows {
			return nil, errProc
		}
		parts := strings.Fields(scanner.Text())
		if len(parts) == 0 {
			continue
		}
		if len(parts) < 10 || len(parts[3]) != 2 {
			return nil, errProc
		}
		addr, portHex, found := strings.Cut(parts[1], ":")
		if !found || len(portHex) != 4 {
			return nil, errProc
		}
		n, err := strconv.ParseUint(portHex, 16, 16)
		if err != nil {
			return nil, errProc
		}
		if int(n) != port || parts[3] != "0A" {
			continue
		}
		ip, valid := address(addr, ipv6)
		if !valid {
			return nil, errProc
		}
		possible := false
		if targetIPv6 {
			// IPv6 wildcard covers native IPv6 loopback regardless of IPV6_V6ONLY.
			// A mapped IPv4 address is not native ::1.
			if !ipv6 || (ip != netip.IPv6Loopback() && !ip.IsUnspecified()) {
				continue
			}
		} else if ipv6 {
			possible = ip.IsUnspecified() ||
				(ip.Is4In6() && (ip.Unmap() == loopback || ip.Unmap().IsUnspecified()))
			if !possible {
				continue // an IPv6-only address is not this endpoint
			}
		} else if ip != loopback && !ip.IsUnspecified() {
			continue
		}
		uid, e1 := strconv.ParseUint(parts[7], 10, 32)
		inode, e2 := strconv.ParseUint(parts[9], 10, 64)
		if e1 != nil || e2 != nil || inode == 0 {
			return nil, errProc
		}
		hits = append(hits, socketRow{uid: uint32(uid), inode: inode, possible: possible})
		// Many exact matching rows are already provably ambiguous.
		if len(hits) > 64 {
			return nil, errProc
		}
	}
	if scanner.Err() != nil || bounded.N <= 0 {
		return nil, errProc
	}
	return hits, nil
}

func scanTable(path string, port int, ipv6 bool, targetIPv6 bool) ([]socketRow, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errProc
	}
	defer f.Close()
	return tcpRowsFor(f, port, ipv6, targetIPv6)
}

func classifySocket(rows []socketRow, uid uint32) (socketRow, string) {
	if len(rows) == 0 {
		return socketRow{}, "no_listener"
	}
	var selected socketRow
	for _, row := range rows {
		if row.possible {
			return socketRow{}, "listener_scope_unknown"
		}
		if row.uid != uid {
			return socketRow{}, "listener_owner_unknown"
		}
		if row.inode == 0 {
			return socketRow{}, "listener_owner_unknown"
		}
		if selected.inode != 0 && selected.inode != row.inode {
			return socketRow{}, "listener_ambiguous"
		}
		selected = row
	}
	return selected, ""
}

func posPID(name string) int {
	if name == "" || len(name) > 12 {
		return 0
	}
	for _, ch := range name {
		if ch < '0' || ch > '9' {
			return 0
		}
	}
	n, err := strconv.Atoi(name)
	if err != nil || n < 1 {
		return 0
	}
	return n
}

func uidOf(info os.FileInfo) (uint32, bool) {
	meta, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return meta.Uid, true
}

func fdOwnsSocket(path, target string, remaining *int) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	for {
		names, readErr := f.Readdirnames(128)
		for _, fd := range names {
			if *remaining <= 0 {
				return false, errProc
			}
			(*remaining)--
			value, e := os.Readlink(filepath.Join(path, fd))
			if e == nil && value == target {
				return true, nil // duplicated fds in one process still constitute one owner
			}
			if e != nil && !os.IsNotExist(e) && !errors.Is(e, syscall.EINVAL) {
				return false, errProc
			}
		}
		if errors.Is(readErr, io.EOF) {
			return false, nil
		}
		if readErr != nil {
			return false, errProc
		}
	}
}

func findOwner(root string, selected socketRow) (int, string) {
	f, err := os.Open(root)
	if err != nil {
		return 0, "listener_owner_unknown"
	}
	defer f.Close()
	target := "socket:[" + strconv.FormatUint(selected.inode, 10) + "]"
	remaining := maxFDEntries
	numProcesses, owner := 0, 0
	incomplete := false
	for {
		entries, readErr := f.ReadDir(128)
		for _, entry := range entries {
			pid := posPID(entry.Name())
			if pid == 0 || !entry.IsDir() {
				continue
			}
			numProcesses++
			if numProcesses > maxProcesses || remaining <= 0 {
				return 0, "listener_owner_unknown"
			}
			info, statErr := entry.Info()
			if statErr != nil {
				if !os.IsNotExist(statErr) {
					incomplete = true
				}
				continue
			}
			uid, ok := uidOf(info)
			if !ok {
				incomplete = true
				continue
			}
			if uid != selected.uid {
				continue
			}
			match, fdErr := fdOwnsSocket(filepath.Join(root, entry.Name(), "fd"), target, &remaining)
			if fdErr != nil {
				if !os.IsNotExist(fdErr) {
					incomplete = true
				}
				continue
			}
			if match {
				if owner != 0 {
					return 0, "listener_ambiguous"
				}
				owner = pid
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return 0, "listener_owner_unknown"
		}
	}
	if owner == 0 || incomplete {
		return 0, "listener_owner_unknown"
	}
	return owner, ""
}

// /proc/<PID>/stat field 22 identifies a specific process generation.
// Field 2 is parenthesized and may itself contain spaces or a closing parenthesis.
func processStart(row string, pid int) (uint64, bool) {
	if !strings.HasPrefix(row, strconv.Itoa(pid)+" (") {
		return 0, false
	}
	end := strings.LastIndexByte(row, ')')
	if end < 0 || end+1 >= len(row) || row[end+1] != ' ' {
		return 0, false
	}
	fields := strings.Fields(row[end+2:])
	if len(fields) < 20 || len(fields[0]) != 1 || fields[0] == "Z" || fields[0] == "X" {
		return 0, false
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	return start, err == nil
}

func readStart(path string, pid int) (uint64, bool) {
	file, e := os.Open(path)
	if e != nil {
		return 0, false
	}
	defer file.Close()
	body, e := io.ReadAll(io.LimitReader(file, maxStatBytes+1))
	if e != nil || len(body) > maxStatBytes {
		return 0, false
	}
	return processStart(string(body), pid)
}

func observeOwner(root string, selected socketRow, pid int) (listenerObservation, string) {
	path := filepath.Join(root, strconv.Itoa(pid))
	stat := filepath.Join(path, "stat")
	start, ok := readStart(stat, pid)
	if !ok {
		return listenerObservation{}, "listener_changed"
	}
	cwd, err := os.Readlink(filepath.Join(path, "cwd"))
	if err != nil || !filepath.IsAbs(cwd) || strings.HasSuffix(cwd, " (deleted)") {
		return listenerObservation{}, "listener_cwd_unknown"
	}
	info, err := os.Stat(path)
	if err != nil {
		return listenerObservation{}, "listener_changed"
	}
	currentUID, ok := uidOf(info)
	end, still := readStart(stat, pid)
	if !ok || currentUID != selected.uid || !still || end != start {
		return listenerObservation{}, "listener_changed"
	}
	return listenerObservation{pid: pid, uid: selected.uid, inode: selected.inode, start: start, cwd: cwd}, ""
}

func probeListenerAddress(port int, address string) (listenerObservation, string) {
	var rows []socketRow
	switch address {
	case IPv6Loopback:
		// An IPv4 listener sharing this port has no bearing on a native IPv6 address.
		var err error
		rows, err = scanTable("/proc/net/tcp6", port, true, true)
		if err != nil {
			return listenerObservation{}, "listener_scope_unknown"
		}
	case IPv4Loopback:
		rows4, err4 := scanTable("/proc/net/tcp", port, false, false)
		rows6, err6 := scanTable("/proc/net/tcp6", port, true, false)
		if err4 != nil || err6 != nil {
			return listenerObservation{}, "listener_scope_unknown"
		}
		rows = append(rows4, rows6...)
	default:
		return listenerObservation{}, "invalid_input"
	}
	selected, reason := classifySocket(rows, uint32(os.Geteuid()))
	if reason != "" {
		return listenerObservation{}, reason
	}
	pid, reason := findOwner("/proc", selected)
	if reason != "" {
		return listenerObservation{}, reason
	}
	return observeOwner("/proc", selected, pid)
}
