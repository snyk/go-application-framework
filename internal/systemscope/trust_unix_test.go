//go:build !windows

package systemscope_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/systemscope"
	"github.com/snyk/go-application-framework/internal/systemscope/systemscopetest"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

type systemFixture struct {
	root     string
	baseDir  string
	path     string
	ownerUID uint32
}

// newSystemFixture lays out <root>/snyk/snyk.json, with the trust check stopping at root and
// expecting the test user as the owner, since files owned by root cannot be created without root.
func newSystemFixture(t *testing.T) *systemFixture {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.Chmod(root, 0o755))
	f := &systemFixture{
		root:     root,
		ownerUID: uint32(os.Getuid()), //nolint:gosec // a uid fits in uint32
	}
	f.reopen(t, filepath.Join(root, "snyk"))
	require.NoError(t, os.MkdirAll(filepath.Dir(f.path), 0o755))
	return f
}

func (f *systemFixture) reopen(t *testing.T, baseDir string) {
	t.Helper()
	path, err := systemscope.FilePath(baseDir, "")
	require.NoError(t, err)
	f.baseDir, f.path = baseDir, path
}

func (f *systemFixture) write(t *testing.T, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(f.path, []byte(content), 0o644))
	require.NoError(t, os.Chmod(f.path, 0o644))
}

// systemValue reads the routed key through Router.SystemValue with the fixture's trust.
func (f *systemFixture) systemValue(t *testing.T) (any, string, error) {
	t.Helper()
	systemscopetest.UseSystemDir(t, func() (string, error) { return f.baseDir, nil }, systemscope.WithTrustedOwner(f.ownerUID), systemscope.WithTrustRoot(f.root))
	config := configuration.NewWithOpts()
	return systemscope.NewRouter(config.GetStorage(), routedKey, isSystemWrite).SystemValue(config)
}

func (f *systemFixture) get(t *testing.T) (any, error) {
	t.Helper()
	value, _, err := f.systemValue(t)
	return value, err
}

func (f *systemFixture) resolve(t *testing.T) string {
	t.Helper()
	value, err := f.get(t)
	require.NoError(t, err)
	text, ok := value.(string)
	require.True(t, ok)
	return text
}

const storedValue = "stored-value"

const storedDocument = `{"` + routedKey + `":"` + storedValue + `","other":"other-value"}`

func TestTrust(t *testing.T) {
	for name, tc := range map[string]struct {
		arrange func(t *testing.T, f *systemFixture)
		wantErr error
		errText string
	}{
		"missing file in a writable base directory is absent": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); require.NoError(t, os.Chmod(f.baseDir, 0o775)) },
		},
		"whitespace-only file is absent": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); f.write(t, " \n\t\n") },
		},
		"broken JSON is an error without the content": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); f.write(t, `{"half":`) },
			wantErr: systemscope.ErrFileNotJSON,
		},
		"a null document is an error": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); f.write(t, "null") },
			wantErr: systemscope.ErrFileNotJSON,
		},
		"an array document is an error": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); f.write(t, "[]") },
			wantErr: systemscope.ErrFileNotJSON,
		},
		"owned by someone else": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument)
				f.ownerUID++
			},
			errText: "owned by uid",
		},
		"group writable file": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument)
				require.NoError(t, os.Chmod(f.path, 0o664))
			},
			errText: "writable by group or others",
		},
		"writable base directory": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument)
				require.NoError(t, os.Chmod(f.baseDir, 0o775))
			},
			errText: "writable by group or others",
		},
		"writable directory above the base directory": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument)
				require.NoError(t, os.Chmod(f.root, 0o777))
			},
			errText: "writable by group or others",
		},
		"symlink at the file": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				target := filepath.Join(f.root, "elsewhere.json")
				require.NoError(t, os.WriteFile(target, []byte(storedDocument), 0o644))
				require.NoError(t, os.Symlink(target, f.path))
			},
			errText: "symbolic link",
		},
		"symlink at the base directory": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument)
				moved := filepath.Join(f.root, "moved")
				require.NoError(t, os.Rename(f.baseDir, moved))
				require.NoError(t, os.Symlink(moved, f.baseDir))
			},
			errText: "symbolic link",
		},
		"directory at the file": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); require.NoError(t, os.Mkdir(f.path, 0o755)) },
			errText: "not a regular file",
		},
		"unreadable file": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				if os.Getuid() == 0 {
					t.Skip("root reads any file")
				}
				f.write(t, storedDocument)
				require.NoError(t, os.Chmod(f.path, 0o000))
			},
			errText: "permission denied",
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSystemFixture(t)
			tc.arrange(t, f)

			value, err := f.get(t)
			switch {
			case tc.wantErr != nil:
				require.ErrorIs(t, err, tc.wantErr)
				assert.NotContains(t, err.Error(), "half")
			case tc.errText != "":
				require.Error(t, err)
				assert.Contains(t, err.Error(), f.path)
				assert.Contains(t, err.Error(), tc.errText)
			default:
				require.NoError(t, err)
				assert.Nil(t, value)
			}
		})
	}
}

func TestTrust_SymlinkAboveTheBaseDirectoryIsFollowed(t *testing.T) {
	f := newSystemFixture(t)
	f.write(t, storedDocument)
	target := filepath.Join(f.root, "real")
	require.NoError(t, os.Mkdir(target, 0o755))
	require.NoError(t, os.Rename(f.baseDir, filepath.Join(target, "snyk")))
	link := filepath.Join(f.root, "link")
	require.NoError(t, os.Symlink(target, link))
	f.reopen(t, filepath.Join(link, "snyk"))

	assert.Equal(t, storedValue, f.resolve(t))
}

func TestTrust_WritableParentOfASymlinkTargetIsRejected(t *testing.T) {
	f := newSystemFixture(t)
	f.write(t, storedDocument)
	open := filepath.Join(f.root, "open")
	require.NoError(t, os.Mkdir(open, 0o755))
	require.NoError(t, os.Chmod(open, 0o777))
	target := filepath.Join(open, "real")
	require.NoError(t, os.Mkdir(target, 0o755))
	require.NoError(t, os.Rename(f.baseDir, filepath.Join(target, "snyk")))
	link := filepath.Join(f.root, "link")
	require.NoError(t, os.Symlink(target, link))
	f.reopen(t, filepath.Join(link, "snyk"))

	_, err := f.get(t)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "writable by group or others")
}

func TestTrust_LeavesTheFileAlone(t *testing.T) {
	f := newSystemFixture(t)
	f.write(t, storedDocument)
	require.NoError(t, os.Chmod(f.path, 0o640))

	assert.Equal(t, storedValue, f.resolve(t))

	info, err := os.Stat(f.path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())
	entries, err := os.ReadDir(f.baseDir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "no lock file is created")
}
