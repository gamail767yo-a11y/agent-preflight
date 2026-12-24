//go:build !linux && (!darwin || !cgo || !preflight_darwin_preview)

package preflight

const passivePlatformSupported = false
const passiveReportScope = ""

func probeListenerAddress(_ int, _ string) (listenerObservation, string) {
	return listenerObservation{}, "unsupported_platform"
}
