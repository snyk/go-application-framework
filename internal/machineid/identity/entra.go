package identity

import (
	"fmt"
	"strings"

	"github.com/google/uuid"
)

var readEntraDeviceID = readEntraDeviceIDPlatform

// EntraDeviceID returns the machine's Microsoft Entra device ID as a lowercase UUID without braces.
// An empty string with a nil error means the machine has none: it is not joined or registered to
// Microsoft Entra, or it does not run Windows. On a device registered to Microsoft Entra rather than
// joined, the ID comes from a work account the current user added; with several, Windows picks one.
func EntraDeviceID() (string, error) {
	raw, err := readEntraDeviceID()
	if err != nil {
		return "", fmt.Errorf("read entra device id: %w", err)
	}
	return normalizeEntraDeviceID(raw), nil
}

// normalizeEntraDeviceID returns raw as a lowercase UUID, or "" when it is not a UUID or is the nil UUID.
func normalizeEntraDeviceID(raw string) string {
	id, err := uuid.Parse(strings.TrimSpace(raw))
	if err != nil || id == uuid.Nil {
		return ""
	}
	return id.String()
}
