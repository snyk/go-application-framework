//go:build windows

package identity

import (
	"testing"
)

// The call itself runs on every Windows machine: one that isn't joined or registered to Microsoft
// Entra, such as a CI runner, gets no device ID and no error.
func TestReadEntraDeviceID_Windows(t *testing.T) {
	raw, err := readEntraDeviceIDPlatform()
	if err != nil {
		t.Fatalf("readEntraDeviceIDPlatform() error = %v", err)
	}
	if raw != "" && normalizeEntraDeviceID(raw) == "" {
		t.Fatalf("readEntraDeviceIDPlatform() = %q, want a UUID", raw)
	}
}
