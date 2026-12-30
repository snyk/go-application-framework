//go:build linux

package signingwire

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// sun_path is 108 bytes on Linux, the terminating NUL included.
func TestSocketPathLimit_IsPinnedOnLinux(t *testing.T) {
	assert.Equal(t, 108, socketPathLimit)
}
