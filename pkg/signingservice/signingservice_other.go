//go:build !linux && !darwin

package signingservice

import (
	"context"
	"errors"
	"fmt"
)

// Run is available on Linux and macOS only. Elsewhere it returns an error that wraps errors.ErrUnsupported and does nothing.
func Run(context.Context, ...Option) error {
	return fmt.Errorf("the signing service is supported on Linux and macOS only: %w", errors.ErrUnsupported)
}
