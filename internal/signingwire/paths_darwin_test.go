//go:build darwin

package signingwire

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// sun_path is 104 bytes on macOS, the terminating NUL included.
func TestSocketPathLimit_IsPinnedOnDarwin(t *testing.T) {
	assert.Equal(t, 104, socketPathLimit)
}
