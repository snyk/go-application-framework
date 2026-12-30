//go:build !windows

package machinecredential

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

type systemFixture struct {
	root     string
	baseDir  string
	path     string
	logs     *bytes.Buffer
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
		logs:     &bytes.Buffer{},
		ownerUID: uint32(os.Getuid()), //nolint:gosec // a uid fits in uint32
	}
	f.reopen(t, filepath.Join(root, "snyk"))
	require.NoError(t, os.MkdirAll(filepath.Dir(f.path), 0o755))
	return f
}

func (f *systemFixture) reopen(t *testing.T, baseDir string) {
	t.Helper()
	path, err := SystemFilePath(baseDir, "")
	require.NoError(t, err)
	f.baseDir, f.path = baseDir, path
}

func (f *systemFixture) write(t *testing.T, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(f.path, []byte(content), 0o644))
	require.NoError(t, os.Chmod(f.path, 0o644))
}

// get reads the credential key through a configuration with the system scope on.
func (f *systemFixture) get(t *testing.T) (any, error) {
	t.Helper()
	logger := zerolog.New(f.logs)
	config := configuration.NewWithOpts()
	RegisterSystemCredential(config, f.baseDir, &logger, WithTrustedOwner(f.ownerUID), WithTrustRoot(f.root))
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
	return config.GetWithError(CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
}

func (f *systemFixture) resolve(t *testing.T) string {
	t.Helper()
	value, err := f.get(t)
	require.NoError(t, err)
	text, ok := value.(string)
	require.True(t, ok)
	return text
}

// storedValue is a usable system scope credential.
var storedValue = func() string {
	key, err := machineenrollment.GenerateKey()
	if err != nil {
		panic(err)
	}
	keyPEM, err := machineenrollment.EncodeKeyPEM(key)
	if err != nil {
		panic(err)
	}
	value, err := json.Marshal(map[string]string{"client_id": "id", "private_key_pem": string(keyPEM), "origin": "https://api.snyk.io"})
	if err != nil {
		panic(err)
	}
	return string(value)
}()

func storedDocument(value string) string {
	return `{"` + CONFIG_KEY_MACHINE_IDENTITY_STORAGE + `":` + quoteJSON(value) + `,"snyk_token":"a-setting"}`
}

func TestSystemReader(t *testing.T) {
	for name, tc := range map[string]struct {
		arrange func(t *testing.T, f *systemFixture)
		want    string
		wantErr error
		errText string
	}{
		"trusted file gives the stored value": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); f.write(t, storedDocument(storedValue)) },
			want:    storedValue,
		},
		"missing file is absent without a warning": {
			arrange: func(*testing.T, *systemFixture) {},
		},
		"missing file in a writable base directory is absent": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); require.NoError(t, os.Chmod(f.baseDir, 0o775)) },
		},
		"whitespace-only file is absent without a warning": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); f.write(t, " \n\t\n") },
		},
		"file without the key is absent": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); f.write(t, `{"snyk_token":"a-setting"}`) },
		},
		"broken JSON is an error without the content": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); f.write(t, `{"half":`) },
			wantErr: errSystemFileNotJSON,
		},
		"a null document is an error": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); f.write(t, "null") },
			wantErr: errSystemFileNotJSON,
		},
		"an array document is an error": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); f.write(t, "[]") },
			wantErr: errSystemFileNotJSON,
		},
		"owned by someone else": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument(storedValue))
				f.ownerUID++
			},
			errText: "owned by uid",
		},
		"group writable file": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument(storedValue))
				require.NoError(t, os.Chmod(f.path, 0o664))
			},
			errText: "writable by group or others",
		},
		"writable base directory": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument(storedValue))
				require.NoError(t, os.Chmod(f.baseDir, 0o775))
			},
			errText: "writable by group or others",
		},
		"writable directory above the base directory": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument(storedValue))
				require.NoError(t, os.Chmod(f.root, 0o777))
			},
			errText: "writable by group or others",
		},
		"symlink at the file": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				target := filepath.Join(f.root, "elsewhere.json")
				require.NoError(t, os.WriteFile(target, []byte(storedDocument(storedValue)), 0o644))
				require.NoError(t, os.Symlink(target, f.path))
			},
			errText: "symbolic link",
		},
		"symlink at the base directory": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument(storedValue))
				moved := filepath.Join(f.root, "moved")
				require.NoError(t, os.Rename(f.baseDir, moved))
				require.NoError(t, os.Symlink(moved, f.baseDir))
			},
			errText: "symbolic link",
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
			errText: "symbolic link",
		},
		"directory at the file": {
			arrange: func(t *testing.T, f *systemFixture) { t.Helper(); require.NoError(t, os.Mkdir(f.path, 0o755)) },
			errText: "not a regular file",
		},
		"file over the size cap": {
			arrange: func(t *testing.T, f *systemFixture) {
				t.Helper()
				f.write(t, storedDocument(strings.Repeat("a", maxSystemFileSize)))
			},
			errText: "larger than",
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
			errText: "permission denied",
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSystemFixture(t)
			tc.arrange(t, f)

			value, err := f.get(t)
			assert.Empty(t, f.logs.String())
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
				if tc.want == "" {
					assert.Empty(t, value)
				} else {
					assert.Equal(t, tc.want, value)
				}
			}
		})
	}
}

func TestSystemReader_SymlinkAboveTheBaseDirectoryIsFollowed(t *testing.T) {
	f := newSystemFixture(t)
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
	f := newSystemFixture(t)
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

	_, err := f.get(t)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "writable by group or others")
}

func TestSystemReader_LeavesTheFileAlone(t *testing.T) {
	f := newSystemFixture(t)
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
