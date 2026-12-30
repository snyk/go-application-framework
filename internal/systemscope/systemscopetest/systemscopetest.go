// Package systemscopetest holds test helpers for the system scope file.
package systemscopetest

import (
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/systemscope"
)

// UseSystemDir makes system scope reads and writes use baseDir and trust for the rest of the test.
func UseSystemDir(t *testing.T, baseDir func() (string, error), trust ...systemscope.TrustOption) {
	t.Helper()
	prevDir, prevTrust := systemscope.EnrollBaseDir, systemscope.EnrollTrust
	systemscope.EnrollBaseDir, systemscope.EnrollTrust = baseDir, trust
	t.Cleanup(func() {
		systemscope.EnrollBaseDir, systemscope.EnrollTrust = prevDir, prevTrust
	})
}

// Trust returns the trust options that accept the current user up to root, or none on Windows.
func Trust(root string) []systemscope.TrustOption {
	if runtime.GOOS == "windows" {
		return nil
	}
	return []systemscope.TrustOption{
		systemscope.WithTrustedOwner(uint32(os.Geteuid())), //nolint:gosec // a uid fits in uint32
		systemscope.WithTrustRoot(root),
	}
}

// UseTrustedSystemDir makes the system scope use a base dir below a fresh trusted temp root and returns the base dir.
func UseTrustedSystemDir(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk")
	UseSystemDir(t, func() (string, error) { return baseDir, nil }, Trust(root)...)
	return baseDir
}

// CurrentGroup returns the name and gid of the current user's primary group.
func CurrentGroup(t *testing.T) (name string, gid uint32) {
	t.Helper()
	u, err := user.Current()
	require.NoError(t, err)
	g, err := user.LookupGroupId(u.Gid)
	require.NoError(t, err)
	parsed, err := strconv.ParseUint(g.Gid, 10, 32)
	require.NoError(t, err)
	return g.Name, uint32(parsed)
}
