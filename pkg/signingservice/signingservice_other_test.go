//go:build !linux && !darwin

package signingservice

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

// Run reports the platform as unsupported, so a caller can test for it with errors.Is.
func TestRun_UnsupportedPlatformWrapsErrUnsupported(t *testing.T) {
	err := Run(context.Background())

	assert.Error(t, err)
	assert.True(t, errors.Is(err, errors.ErrUnsupported), "got %v", err)
}
