//go:build linux || darwin

// Package signingd is the daemon side of the machine credential signing socket. It holds the machine's
// key and answers client assertion requests for audiences on its allowlist. It must not import pkg/auth.
package signingd

import (
	"context"
	"errors"

	"github.com/snyk/go-application-framework/internal/machinecredential"
)

// ErrNotEnrolled is returned by KeyStore.Load when there is no credential. It answers not_enrolled.
var ErrNotEnrolled = errors.New("no credential")

// KeyStore loads the credential and the token URLs it may sign an assertion for. Any error other than
// ErrNotEnrolled answers internal.
type KeyStore interface {
	Load(ctx context.Context) (machinecredential.Credential, []string, error)
}
