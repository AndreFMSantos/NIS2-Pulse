package tlsprobe

import (
	"slices"
	"testing"
)

// The renegotiation SCSV belongs in hellos up to TLS 1.2 and never in TLS 1.3.
func TestWithSCSV(t *testing.T) {
	in := []uint16{0x1301}
	for _, v := range []uint16{VersionTLS12, VersionTLS13} {
		got := withSCSV(v, in)
		if has := slices.Contains(got, SCSVRenegotiation); has != (v != VersionTLS13) {
			t.Errorf("version %#x: SCSV present = %v", v, has)
		}
	}
}
