//go:build linux || darwin

package signingclient

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMarkerPresent_AbsentPathIsUnmanaged(t *testing.T) {
	path, managed := MarkerPresent([]string{filepath.Join(t.TempDir(), "managed")})

	assert.False(t, managed)
	assert.Empty(t, path)
}

func TestMarkerPresent_ExistingPathIsManagedWhateverItsContent(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "managed")
	require.NoError(t, os.WriteFile(marker, []byte("not a known format"), 0o600))

	path, managed := MarkerPresent([]string{marker})

	assert.True(t, managed)
	assert.Equal(t, marker, path)
}

// ENOTDIR means a parent is not a directory, so the marker cannot be there.
func TestMarkerPresent_NotADirectoryIsUnmanaged(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(parent, nil, 0o600))

	_, managed := MarkerPresent([]string{filepath.Join(parent, "managed")})

	assert.False(t, managed)
}

// Any path present means managed, even when another path is absent.
func TestMarkerPresent_AnyPathPresentMeansManaged(t *testing.T) {
	present := filepath.Join(t.TempDir(), "managed")
	require.NoError(t, os.WriteFile(present, nil, 0o600))

	path, managed := MarkerPresent([]string{filepath.Join(t.TempDir(), "absent"), present})

	assert.True(t, managed)
	assert.Equal(t, present, path)
}

// permissionError is the error an lstat returns when the caller cannot search the marker's directory.
var permissionError = &fs.PathError{Op: "lstat", Err: syscall.EACCES}

// The seam replaces lstat and stat, so the permission rules are tested without root: the marker lstat
// fails with EACCES, and the parent stat either succeeds (a directory) or fails with the given error.
func TestMarkerPresent_PermissionErrorRules(t *testing.T) {
	const marker = "/etc/snyk/managed"
	deniedLstat := func(string) (fs.FileInfo, error) { return nil, permissionError }
	dirInfo := fakeInfo{dir: true}

	tests := []struct {
		name        string
		parentStat  func(string) (fs.FileInfo, error)
		wantManaged bool
	}{
		{
			name:        "parent is a directory that stats: the error is about the marker, so managed",
			parentStat:  func(string) (fs.FileInfo, error) { return dirInfo, nil },
			wantManaged: true,
		},
		{
			name:        "parent cannot be stat'ed with EACCES: unmanaged",
			parentStat:  func(string) (fs.FileInfo, error) { return nil, permissionError },
			wantManaged: false,
		},
		{
			name:        "parent does not exist: unmanaged",
			parentStat:  func(string) (fs.FileInfo, error) { return nil, fs.ErrNotExist },
			wantManaged: false,
		},
		{
			name:        "parent exists but is not a directory: unmanaged",
			parentStat:  func(string) (fs.FileInfo, error) { return fakeInfo{dir: false}, nil },
			wantManaged: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, managed := markerPresent([]string{marker}, deniedLstat, tt.parentStat)

			assert.Equal(t, tt.wantManaged, managed)
			if tt.wantManaged {
				assert.Equal(t, marker, path)
			} else {
				assert.Empty(t, path)
			}
		})
	}
}

// Other lstat errors keep the fail-closed rule: a path that cannot be checked counts as managed.
func TestMarkerPresent_OtherLstatErrorsAreManaged(t *testing.T) {
	ioError := &fs.PathError{Op: "lstat", Err: syscall.EIO}
	path, managed := markerPresent([]string{"/etc/snyk/managed"},
		func(string) (fs.FileInfo, error) { return nil, ioError },
		func(string) (fs.FileInfo, error) { return fakeInfo{dir: true}, nil })

	assert.True(t, managed)
	assert.Equal(t, "/etc/snyk/managed", path)
}

type fakeInfo struct{ dir bool }

func (fakeInfo) Name() string { return "" }
func (fakeInfo) Size() int64  { return 0 }
func (f fakeInfo) Mode() fs.FileMode {
	if f.dir {
		return fs.ModeDir | 0o755
	}
	return 0o644
}
func (fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool      { return f.dir }
func (fakeInfo) Sys() any           { return nil }
