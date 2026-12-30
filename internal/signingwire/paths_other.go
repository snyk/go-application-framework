//go:build !linux && !darwin

package signingwire

// There is no signing service on other platforms. The default paths are empty, so nothing can be read from them;
// the callers that would use them are excluded on these platforms too. A service directory is refused.
const (
	defaultSocketPath = ""
	defaultMarkerPath = ""
	defaultKeyPath    = ""

	socketPathLimit = 0

	serviceDirectorySupported = false
)
