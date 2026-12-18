//go:build !windows

package machinecredential

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
)

const storedValue = `{"client_id":"id","private_key_pem":"pem","origin":"https://api.snyk.io"}`

type systemFixture struct {
	root     string
	baseDir  string
	profile  string
	path     string
	logs     *bytes.Buffer
	ownerUID uint32
}

// newSystemFixture lays out <root>/snyk/snyk_profiles/<profile>.json, with the trust check stopping at root and
// expecting the test user as the owner, since files owned by root cannot be created without root.
func newSystemFixture(t *testing.T, profileName string) *systemFixture {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.Chmod(root, 0o755))
	f := &systemFixture{
		root:     root,
		profile:  profileName,
		logs:     &bytes.Buffer{},
		ownerUID: uint32(os.Getuid()), //nolint:gosec // a uid fits in uint32
	}
	f.reopen(t, filepath.Join(root, "snyk"))
	require.NoError(t, os.MkdirAll(filepath.Dir(f.path), 0o755))
	return f
}

func (f *systemFixture) reopen(t *testing.T, baseDir string) {
	t.Helper()
	path, err := SystemFilePath(baseDir, f.profile)
	require.NoError(t, err)
	f.baseDir, f.path = baseDir, path
}

func (f *systemFixture) write(t *testing.T, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(f.path, []byte(content), 0o644))
	require.NoError(t, os.Chmod(f.path, 0o644))
}

// resolve resolves the system key of a configuration with the system scope on and a planted value set.
func (f *systemFixture) resolve(t *testing.T) string {
	t.Helper()
	config := configuration.NewWithOpts()
	logger := zerolog.New(f.logs)
	RegisterSystemCredential(config, f.baseDir, &logger, WithTrustedOwner(f.ownerUID), WithTrustRoot(f.root))
	if f.profile != "" {
		registry, err := profile.NewFileRegistry(t.TempDir(), config)
		require.NoError(t, err)
		p, err := registry.Profile(f.profile)
		require.NoError(t, err)
		config = p.Configuration()
	}
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
	config.Set(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, "planted")
	return config.GetString(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE)
}

func storedDocument(value string) string {
	return `{"` + CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE + `":` + quoteJSON(value) + `,"snyk_token":"a-setting"}`
}

func TestSystemReader(t *testing.T) {
	for name, tc := range map[string]struct {
		profile string
		arrange func(t *testing.T, f *systemFixture)
		want    string
		warning string
	}{
		"trusted file gives the stored value": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); f.write(t, storedDocument(storedValue)) },
			want:    storedValue,
		},
		"a named profile reads its own file": {
			profile: "work",
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); f.write(t, storedDocument(storedValue)) },
			want:    storedValue,
		},
		"missing file is absent without a warning": {
			arrange: func(*testing.T, *systemFixture) {},
		},
		"missing directory is absent without a warning": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); require.NoError(t, os.RemoveAll(f.baseDir)) },
		},
		"empty file is absent without a warning": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); f.write(t, "") },
		},
		"whitespace-only file is absent without a warning": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); f.write(t, " \n\t\n") },
		},
		"file without the key is absent": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); f.write(t, `{"snyk_token":"a-setting"}`) },
		},
		"broken JSON gives the raw text": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); f.write(t, `{"half":`) },
			want:    `{"half":`,
		},
		"owned by someone else": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument(storedValue))
				f.ownerUID++
			},
			warning: "owned by uid",
		},
		"group writable file": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument(storedValue))
				require.NoError(t, os.Chmod(f.path, 0o664))
			},
			warning: "writable by group or others",
		},
		"world writable file": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument(storedValue))
				require.NoError(t, os.Chmod(f.path, 0o646))
			},
			warning: "writable by group or others",
		},
		"writable base directory": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument(storedValue))
				require.NoError(t, os.Chmod(f.baseDir, 0o775))
			},
			warning: "writable by group or others",
		},
		"writable profiles directory": {
			profile: "work",
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument(storedValue))
				require.NoError(t, os.Chmod(filepath.Dir(f.path), 0o757))
			},
			warning: "writable by group or others",
		},
		"writable directory above the base directory": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument(storedValue))
				require.NoError(t, os.Chmod(f.root, 0o777))
			},
			warning: "writable by group or others",
		},
		"symlink at the file": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				target := filepath.Join(f.root, "elsewhere.json")
				require.NoError(t, os.WriteFile(target, []byte(storedDocument(storedValue)), 0o644))
				require.NoError(t, os.Symlink(target, f.path))
			},
			warning: "symbolic link",
		},
		"symlink at the base directory": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument(storedValue))
				moved := filepath.Join(f.root, "moved")
				require.NoError(t, os.Rename(f.baseDir, moved))
				require.NoError(t, os.Symlink(moved, f.baseDir))
			},
			warning: "symbolic link",
		},
		"symlink at the profiles directory": {
			profile: "work",
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument(storedValue))
				profiles := filepath.Dir(f.path)
				moved := filepath.Join(f.root, "moved")
				require.NoError(t, os.Rename(profiles, moved))
				require.NoError(t, os.Symlink(moved, profiles))
			},
			warning: "symbolic link",
		},
		"symlink at the base directory given with a trailing slash": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument(storedValue))
				moved := filepath.Join(f.root, "moved")
				require.NoError(t, os.Rename(f.baseDir, moved))
				require.NoError(t, os.Symlink(moved, f.baseDir))
				f.reopen(t, f.baseDir+string(filepath.Separator))
			},
			warning: "symbolic link",
		},
		"directory at the file": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); require.NoError(t, os.Mkdir(f.path, 0o755)) },
			warning: "not a regular file",
		},
		"FIFO at the file": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); require.NoError(t, syscall.Mkfifo(f.path, 0o644)) },
			warning: "not a regular file",
		},
		"file over the size cap": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument(strings.Repeat("a", maxSystemFileSize)))
			},
			warning: "larger than",
		},
		"unreadable file": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				if os.Getuid() == 0 {
					t.Skip("root reads any file")
				}
				f.write(t, storedDocument(storedValue))
				require.NoError(t, os.Chmod(f.path, 0o000))
			},
			warning: "permission denied",
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSystemFixture(t, tc.profile)
			tc.arrange(t, f)

			assert.Equal(t, tc.want, f.resolve(t))
			if tc.warning == "" {
				assert.Empty(t, f.logs.String())
				return
			}
			assert.Contains(t, f.logs.String(), `"level":"warn"`)
			assert.Contains(t, f.logs.String(), f.path)
			assert.Contains(t, f.logs.String(), tc.warning)
		})
	}
}

func TestSystemReader_SymlinkAboveTheBaseDirectoryIsFollowed(t *testing.T) {
	f := newSystemFixture(t, "")
	f.write(t, storedDocument(storedValue))
	target := filepath.Join(f.root, "real")
	require.NoError(t, os.Mkdir(target, 0o755))
	require.NoError(t, os.Rename(f.baseDir, filepath.Join(target, "snyk")))
	link := filepath.Join(f.root, "link")
	require.NoError(t, os.Symlink(target, link))
	f.reopen(t, filepath.Join(link, "snyk"))

	assert.Equal(t, storedValue, f.resolve(t))
}

func TestSystemReader_WritableParentOfASymlinkTargetIsRejected(t *testing.T) {
	f := newSystemFixture(t, "")
	f.write(t, storedDocument(storedValue))
	open := filepath.Join(f.root, "open")
	require.NoError(t, os.Mkdir(open, 0o755))
	require.NoError(t, os.Chmod(open, 0o777))
	target := filepath.Join(open, "real")
	require.NoError(t, os.Mkdir(target, 0o755))
	require.NoError(t, os.Rename(f.baseDir, filepath.Join(target, "snyk")))
	link := filepath.Join(f.root, "link")
	require.NoError(t, os.Symlink(target, link))
	f.reopen(t, filepath.Join(link, "snyk"))

	assert.Empty(t, f.resolve(t))
	assert.Contains(t, f.logs.String(), `"level":"warn"`)
	assert.Contains(t, f.logs.String(), "writable by group or others")
}

func TestSystemReader_LeavesTheFileAlone(t *testing.T) {
	f := newSystemFixture(t, "")
	f.write(t, storedDocument(storedValue))
	require.NoError(t, os.Chmod(f.path, 0o640))

	assert.Equal(t, storedValue, f.resolve(t))

	info, err := os.Stat(f.path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())
	entries, err := os.ReadDir(f.baseDir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "no lock file is created")
}
