//go:build darwin && cgo && preflight_darwin_preview

package preflight

/*
#include "proc_darwin_preview.h"
*/
import "C"

import (
	"path/filepath"
)

const passivePlatformSupported = true
const passiveReportScope = "darwin_bsd_tcp_preview"

// This source-only preview deliberately requires an explicit build tag. It
// verifies BSD TCP metadata using Darwin's private, changeable SDK interfaces.
// It never falls back to lsof, process names or command lines on missing evidence.
func probeListenerAddress(port int, address string) (listenerObservation, string) {
	if port < 1 || port > 65535 {
		return listenerObservation{}, "invalid_input"
	}
	var ipv6 C.int
	switch address {
	case IPv4Loopback:
	case IPv6Loopback:
		ipv6 = 1
	default:
		return listenerObservation{}, "invalid_input"
	}
	var out C.struct_ap_observation
	status := C.ap_probe(C.uint16_t(port), ipv6, &out)
	switch status {
	case C.AP_OK:
		cwd := C.GoString(&out.cwd[0])
		if out.n_scope_generation == 0 {
			return listenerObservation{}, "listener_scope_unknown"
		}
		if !usablePath(cwd) || !filepath.IsAbs(cwd) || out.cwd_inode == 0 || out.socket_id == 0 || out.generation == 0 || out.start == 0 || out.pid <= 0 {
			return listenerObservation{}, "listener_cwd_unknown"
		}
		return listenerObservation{pid: int(out.pid), uid: uint32(out.uid), inode: uint64(out.socket_id), start: uint64(out.start), cwd: cwd, socketGeneration: uint64(out.generation), scopeGeneration: uint64(out.n_scope_generation), cwdDevice: uint64(out.cwd_device), cwdInode: uint64(out.cwd_inode)}, ""
	case C.AP_NO_LISTENER:
		return listenerObservation{}, "bsd_listener_not_observed"
	case C.AP_AMBIGUOUS:
		return listenerObservation{}, "listener_ambiguous"
	case C.AP_OWNER_UNKNOWN:
		return listenerObservation{}, "listener_owner_unknown"
	case C.AP_CWD_UNKNOWN:
		return listenerObservation{}, "listener_cwd_unknown"
	case C.AP_CHANGED:
		return listenerObservation{}, "listener_changed"
	default:
		return listenerObservation{}, "listener_scope_unknown"
	}
}
