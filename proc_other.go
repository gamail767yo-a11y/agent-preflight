//go:build !linux

package preflight

func probeListenerAddress(_ int, _ string) (listenerObservation, string) {
	return listenerObservation{}, "unsupported_platform"
}
