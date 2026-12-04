package configuration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	answerNoStorage      = "the configuration has no storage"
	answerNoHome         = "the home directory could not be determined"
	answerPinnedUnusable = "the configured configuration file cannot be used"
	answerCannotLock     = "the configuration storage cannot be locked"
	answerCannotWrite    = "the configuration file cannot be read and written"
)

// storageAnswer is everything a caller can observe about the storage of a configuration.
type storageAnswer struct {
	err         string           // the CheckStorage error with the placeholders of expectedMessage, empty for no error
	is          []error          // the errors of checkedErrors that the CheckStorage error matches
	cause       func(error) bool // reports whether the CheckStorage error keeps its underlying error, nil to skip
	storage     bool             // GetStorage() is not nil
	pinned      bool             // IsPinned
	logged      string           // substring of what NewWithOpts logs, empty when it logs nothing
	absent      bool             // CheckStorage leaves no file
	fileMode    os.FileMode      // mode of the file after CheckStorage
	keeps       string           // content the file still holds after CheckStorage, empty to skip
	warnBefore  bool             // WorkingDirConfigFileWarning is not empty before CheckStorage
	warnAfter   bool             // WorkingDirConfigFileWarning is not empty after CheckStorage
	description string           // what the row shows that a caller cannot tell from the error
}

type storageUseCase struct {
	name     string
	posix    bool // needs POSIX permissions: skipped on Windows and as root
	timeout  time.Duration
	canceled bool // CheckStorage gets a context canceled before the call
	setup    func(t *testing.T) (config Configuration, file string)
	want     storageAnswer
}

func Test_CheckStorage_UseCases(t *testing.T) {
	cases := []storageUseCase{
		// WithFiles("snyk"): the default file in the configstore directory of the home directory
		{
			name:  "default file missing",
			setup: defaultFile(nil),
			want:  storageAnswer{storage: true, fileMode: 0o600, description: "CheckStorage creates the file"},
		},
		{
			name:  "default file valid",
			setup: defaultFile(writeFile(`{"org":"my-org"}`, 0o600)),
			want:  storageAnswer{storage: true, fileMode: 0o600, keeps: `{"org":"my-org"}`},
		},
		{
			name:  "default file 0644",
			posix: true,
			setup: defaultFile(writeFile(`{"org":"my-org"}`, 0o644)),
			want:  storageAnswer{storage: true, fileMode: 0o600, keeps: `{"org":"my-org"}`, description: "CheckStorage narrows the mode"},
		},
		{
			name:  "default file read-only",
			posix: true,
			setup: defaultFile(writeFile(`{"org":"my-org"}`, 0o400)),
			want:  storageAnswer{storage: true, fileMode: 0o600, keeps: `{"org":"my-org"}`, description: "CheckStorage replaces a read-only file"},
		},
		{
			name:  "default file empty",
			setup: defaultFile(writeFile(``, 0o600)),
			want:  storageAnswer{storage: true, fileMode: 0o600},
		},
		{
			name:  "default file blank",
			setup: defaultFile(writeFile(" \n", 0o600)),
			want: storageAnswer{
				err: answerCannotWrite + ": unexpected end of JSON input", is: []error{ErrStorageUnwritable}, cause: isJSONSyntaxError,
				storage: true, fileMode: 0o600, keeps: " \n",
			},
		},
		{
			name:  "default file corrupt",
			setup: defaultFile(writeFile(`{`, 0o600)),
			want: storageAnswer{
				err: answerCannotWrite + ": unexpected end of JSON input", is: []error{ErrStorageUnwritable}, cause: isJSONSyntaxError,
				storage: true, fileMode: 0o600, keeps: `{`, description: "NewWithOpts reads nothing and logs nothing",
			},
		},
		{
			name: "default file is a directory",
			setup: func(t *testing.T) (Configuration, string) {
				t.Helper()
				config, _ := defaultFile(func(t *testing.T, file string) {
					t.Helper()
					require.NoError(t, os.MkdirAll(file, 0o700))
				})(t)
				return config, ""
			},
			want: storageAnswer{err: answerCannotWrite + ": <read storage>", is: []error{ErrStorageUnwritable}, storage: true},
		},
		{
			name: "default storage removed",
			setup: func(t *testing.T) (Configuration, string) {
				t.Helper()
				config, file := defaultFile(writeFile(`{"org":"my-org"}`, 0o600))(t)
				config.SetStorage(nil)
				return config, file
			},
			want: storageAnswer{
				err: answerNoStorage, is: []error{ErrNoStorage}, fileMode: 0o600, keeps: `{"org":"my-org"}`,
				description: "a removed storage is not a missing home directory",
			},
		},
		{
			name:  "home directory unset",
			setup: withHome(""),
			want: storageAnswer{
				err: answerNoHome + ": " + homeNotDefined(), is: []error{ErrNoHomeDirectory}, absent: true,
				logged: "continuing in memory without configuration files",
			},
		},
		{
			name:  "home directory relative",
			setup: withHome("relative-home"),
			want: storageAnswer{
				err: answerNoHome + `: "relative-home" is not an absolute path`, is: []error{ErrNoHomeDirectory}, absent: true,
				logged: "continuing in memory without configuration files",
			},
		},
		{
			name: "storage attached without a home directory, then removed",
			setup: func(t *testing.T) (Configuration, string) {
				t.Helper()
				config, file := withHome("")(t)
				config.SetStorage(NewJsonStorage(filepath.Join(t.TempDir(), "snyk.json")))
				config.SetStorage(nil)
				return config, file
			},
			want: storageAnswer{
				err: answerNoHome + ": " + homeNotDefined(), is: []error{ErrNoHomeDirectory}, absent: true,
				logged: "continuing in memory without configuration files", description: "the reason recorded at creation outlives SetStorage",
			},
		},
		{
			name:  "home directory read-only",
			posix: true,
			setup: func(t *testing.T) (Configuration, string) {
				t.Helper()
				config, file := defaultFile(nil)(t)
				readOnly(t, homeOf(file))
				return config, file
			},
			want: storageAnswer{
				err: answerCannotLock + ": mkdir <home>/.config: permission denied", is: []error{ErrStorageUnwritable}, cause: isPermissionError,
				storage: true, absent: true, description: "NewWithOpts gives a storage that cannot write",
			},
		},
		{
			name:  "configstore directory read-only",
			posix: true,
			setup: defaultFile(func(t *testing.T, file string) {
				t.Helper()
				writeFile(`{"org":"my-org"}`, 0o600)(t, file)
				readOnly(t, filepath.Dir(file))
			}),
			want: storageAnswer{
				err: answerCannotLock + ": open <store>/snyk.json.lock: permission denied", is: []error{ErrStorageUnwritable}, cause: isPermissionError,
				storage: true, fileMode: 0o600, keeps: `{"org":"my-org"}`,
			},
		},
		{
			name:    "default file locked by another process",
			timeout: 300 * time.Millisecond,
			setup:   defaultFile(holdLock),
			want:    storageAnswer{err: answerCannotLock + ": context deadline exceeded", is: []error{ErrStorageBusy}, storage: true, absent: true},
		},
		{
			name:     "default file with a canceled context",
			canceled: true,
			setup:    defaultFile(writeFile(`{"org":"my-org"}`, 0o600)),
			want: storageAnswer{
				err: answerCannotLock + ": context canceled", is: []error{context.Canceled},
				storage: true, fileMode: 0o600, keeps: `{"org":"my-org"}`,
			},
		},
		{
			name: "snyk.json in the working directory without a default file",
			setup: func(t *testing.T) (Configuration, string) {
				t.Helper()
				home := t.TempDir()
				t.Setenv("HOME", home)
				t.Setenv("USERPROFILE", home)
				workingDir := t.TempDir()
				t.Chdir(workingDir)
				writeFile(`{"api":"token"}`, 0o600)(t, filepath.Join(workingDir, "snyk.json"))
				return NewWithOpts(WithFiles("snyk")), filepath.Join(home, ".config", "configstore", "snyk.json")
			},
			want: storageAnswer{storage: true, fileMode: 0o600, warnBefore: true, warnAfter: true, description: "the ignored file is still reported after CheckStorage creates the default file"},
		},
		{
			name: "snyk.json in the working directory with a default file",
			setup: func(t *testing.T) (Configuration, string) {
				t.Helper()
				config, file := defaultFile(writeFile(`{"org":"my-org"}`, 0o600))(t)
				workingDir, err := os.Getwd()
				require.NoError(t, err)
				writeFile(`{"api":"token"}`, 0o600)(t, filepath.Join(workingDir, "snyk.json"))
				return config, file
			},
			want: storageAnswer{storage: true, fileMode: 0o600, keeps: `{"org":"my-org"}`, warnBefore: true, warnAfter: true, description: "the ignored file is reported while the default file is in use"},
		},

		// WithPinnedFile: the file a user names
		{
			name:  "pinned file missing",
			setup: pinnedFile("snyk.json", nil),
			want:  storageAnswer{storage: true, pinned: true, fileMode: 0o600, description: "CheckStorage creates the file"},
		},
		{
			name:  "pinned file in a missing directory",
			setup: pinnedFile(filepath.Join("missing", "snyk.json"), nil),
			want:  storageAnswer{storage: true, pinned: true, fileMode: 0o600, description: "CheckStorage creates the directory and the file"},
		},
		{
			name:  "pinned file valid",
			setup: pinnedFile("snyk.json", writeFile(`{"org":"my-org"}`, 0o600)),
			want:  storageAnswer{storage: true, pinned: true, fileMode: 0o600, keeps: `{"org":"my-org"}`},
		},
		{
			name:  "pinned file blank",
			setup: pinnedFile("snyk.json", writeFile(" \n", 0o600)),
			want:  storageAnswer{storage: true, pinned: true, fileMode: 0o600},
		},
		{
			name:  "pinned file 0644",
			posix: true,
			setup: pinnedFile("snyk.json", writeFile(`{"org":"my-org"}`, 0o644)),
			want:  storageAnswer{storage: true, pinned: true, fileMode: 0o600, keeps: `{"org":"my-org"}`, description: "CheckStorage narrows the mode"},
		},
		{
			name:  "pinned file read-only",
			posix: true,
			setup: pinnedFile("snyk.json", writeFile(`{"org":"my-org"}`, 0o400)),
			want:  storageAnswer{storage: true, pinned: true, fileMode: 0o600, keeps: `{"org":"my-org"}`, description: "CheckStorage replaces a read-only file"},
		},
		{
			name:  "pinned file unreadable",
			posix: true,
			setup: pinnedFile("snyk.json", writeFile(`{"org":"my-org"}`, 0o000)),
			want: storageAnswer{
				err: answerPinnedUnusable + ": open <dir>/snyk.json: permission denied", is: []error{ErrPinnedFileUnusable}, cause: isPermissionError,
				pinned: true, logged: "permission denied", fileMode: 0o000, description: "the error carries the logged reason",
			},
		},
		{
			name:  "pinned file corrupt",
			setup: pinnedFile("snyk.json", writeFile(`{`, 0o600)),
			want: storageAnswer{
				err: answerPinnedUnusable + ": <dir>/snyk.json is not valid JSON: unexpected end of JSON input", is: []error{ErrPinnedFileUnusable}, cause: isJSONSyntaxError,
				pinned: true, logged: "is not valid JSON: unexpected end of JSON input", fileMode: 0o600, keeps: `{`, description: "the error carries the logged reason",
			},
		},
		{
			name:  "pinned file in a read-only directory",
			posix: true,
			setup: pinnedFile("snyk.json", func(t *testing.T, file string) {
				t.Helper()
				writeFile(`{"org":"my-org"}`, 0o600)(t, file)
				readOnly(t, filepath.Dir(file))
			}),
			want: storageAnswer{
				err: answerPinnedUnusable + ": " + answerCannotLock + ": open <dir>/snyk.json.lock: permission denied",
				is:  []error{ErrPinnedFileUnusable, ErrStorageUnwritable}, cause: isPermissionError,
				storage: true, pinned: true, fileMode: 0o600, keeps: `{"org":"my-org"}`,
			},
		},
		{
			name:    "pinned file locked by another process",
			timeout: 300 * time.Millisecond,
			setup:   pinnedFile("snyk.json", holdLock),
			want: storageAnswer{
				err: answerPinnedUnusable + ": " + answerCannotLock + ": context deadline exceeded", is: []error{ErrPinnedFileUnusable, ErrStorageBusy},
				storage: true, pinned: true, absent: true,
			},
		},
		{
			name:     "pinned file with a canceled context",
			canceled: true,
			setup:    pinnedFile("snyk.json", writeFile(`{"org":"my-org"}`, 0o600)),
			want: storageAnswer{
				err: answerCannotLock + ": context canceled", is: []error{context.Canceled},
				storage: true, pinned: true, fileMode: 0o600, keeps: `{"org":"my-org"}`,
			},
		},
		{
			name:  "pinned storage replaced by one in a read-only directory",
			posix: true,
			setup: func(t *testing.T) (Configuration, string) {
				t.Helper()
				config, _ := pinnedFile("snyk.json", writeFile(`{"org":"my-org"}`, 0o600))(t)
				replacement := filepath.Join(t.TempDir(), "snyk.json")
				writeFile(`{"org":"ide-org"}`, 0o600)(t, replacement)
				readOnly(t, filepath.Dir(replacement))
				config.SetStorage(NewJsonStorage(replacement))
				return config, replacement
			},
			want: storageAnswer{
				err: answerCannotLock + ": open <dir>/snyk.json.lock: permission denied", is: []error{ErrStorageUnwritable}, cause: isPermissionError,
				storage: true, pinned: true, fileMode: 0o600, keeps: `{"org":"ide-org"}`, description: "a replaced storage is not the pinned file",
			},
		},
		{
			name: "pinned storage removed",
			setup: func(t *testing.T) (Configuration, string) {
				t.Helper()
				config, file := pinnedFile("snyk.json", writeFile(`{"org":"my-org"}`, 0o600))(t)
				config.SetStorage(nil)
				return config, file
			},
			want: storageAnswer{err: answerNoStorage, is: []error{ErrNoStorage}, pinned: true, fileMode: 0o600, keeps: `{"org":"my-org"}`},
		},
		{
			name:  "pinned path is a directory",
			setup: pinnedPath(func(t *testing.T, dir string) string { t.Helper(); return dir }),
			want: storageAnswer{
				err: answerPinnedUnusable + `: configuration file path "<dir>" is a directory`, is: []error{ErrPinnedFileUnusable},
				pinned: true, absent: true, logged: "is a directory", description: "the error carries the logged reason",
			},
		},
		{
			name:  "pinned path relative",
			setup: pinnedPath(func(*testing.T, string) string { return "snyk.json" }),
			want: storageAnswer{
				err: answerPinnedUnusable + `: configuration file "snyk.json" is not an absolute path`, is: []error{ErrPinnedFileUnusable},
				pinned: true, absent: true, logged: "is not an absolute path", description: "the error carries the logged reason",
			},
		},
		{
			name: "pinned path ends with a separator",
			setup: pinnedPath(func(_ *testing.T, dir string) string {
				return filepath.Join(dir, "snyk.json") + string(filepath.Separator)
			}),
			want: storageAnswer{
				err: answerPinnedUnusable + `: configuration file path "<dir>/snyk.json/" ends with a separator`, is: []error{ErrPinnedFileUnusable},
				pinned: true, absent: true, logged: "ends with a separator", description: "the error carries the logged reason",
			},
		},
		{
			name:  "pinned path with a NUL byte",
			setup: pinnedPath(func(_ *testing.T, dir string) string { return filepath.Join(dir, "snyk\x00.json") }),
			want: storageAnswer{
				err: answerPinnedUnusable + ": configuration file path contains a NUL byte", is: []error{ErrPinnedFileUnusable},
				pinned: true, absent: true, logged: "contains a NUL byte", description: "the error carries the logged reason",
			},
		},
		{
			name: "storage attached to a rejected pinned path, then removed",
			setup: func(t *testing.T) (Configuration, string) {
				t.Helper()
				config, file := pinnedPath(func(*testing.T, string) string { return "snyk.json" })(t)
				config.SetStorage(NewJsonStorage(filepath.Join(t.TempDir(), "snyk.json")))
				config.SetStorage(nil)
				return config, file
			},
			want: storageAnswer{
				err: answerPinnedUnusable + `: configuration file "snyk.json" is not an absolute path`, is: []error{ErrPinnedFileUnusable},
				pinned: true, absent: true, logged: "is not an absolute path", description: "the reason recorded at creation outlives SetStorage",
			},
		},

		// neither WithFiles nor WithPinnedFile
		{
			name:  "no files",
			setup: noFiles(nil),
			want:  storageAnswer{err: answerNoStorage, is: []error{ErrNoStorage}},
		},
		{
			name:  "empty storage",
			setup: noFiles(func(c Configuration, _ string) { c.SetStorage(&EmptyStorage{}) }),
			want:  storageAnswer{err: answerNoStorage, is: []error{ErrNoStorage}, storage: true, absent: true},
		},
		{
			name:  "storage attached after creation",
			setup: noFiles(func(c Configuration, file string) { c.SetStorage(NewJsonStorage(file)) }),
			want:  storageAnswer{storage: true, fileMode: 0o600, description: "CheckStorage creates the file"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.posix && (runtime.GOOS == "windows" || os.Geteuid() == 0) {
				t.Skip("needs POSIX permissions that bind the user")
			}
			logs := captureLog(t)
			config, file := tc.setup(t)
			want := tc.want
			want.err = expectedMessage(tc.want.err, config, file)
			check := func(c Configuration) error {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.timeout > 0 {
					ctx, cancel = context.WithTimeout(ctx, tc.timeout)
					defer cancel()
				}
				if tc.canceled {
					cancel()
				}
				return CheckStorage(ctx, c)
			}
			got := storageAnswer{
				storage:    config.GetStorage() != nil,
				pinned:     IsPinned(config),
				warnBefore: WorkingDirConfigFileWarning(config) != "",
			}

			err := check(config)

			got.warnAfter = WorkingDirConfigFileWarning(config) != ""
			assertCheckStorageAnswer(t, want, err)
			assert.Equal(t, want.storage, got.storage, "GetStorage() != nil")
			assert.Equal(t, want.pinned, got.pinned, "IsPinned")
			assert.Equal(t, want.warnBefore, got.warnBefore, "WorkingDirConfigFileWarning before CheckStorage")
			assert.Equal(t, want.warnAfter, got.warnAfter, "WorkingDirConfigFileWarning after CheckStorage")
			if want.logged == "" {
				assert.Empty(t, logs.String(), "NewWithOpts log")
			} else {
				assert.Contains(t, logs.String(), want.logged, "NewWithOpts log")
			}
			if file != "" {
				assertFileAfterCheck(t, file, want)
			}

			assertCheckStorageAnswer(t, want, check(config.Clone()))
		})
	}
}

func Test_Set_WritesAFileThatCheckStorageRefusesInAReadOnlyDirectory(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions that bind the user")
	}
	config, file := pinnedFile("snyk.json", func(t *testing.T, file string) {
		t.Helper()
		writeFile(`{"org":"my-org"}`, 0o600)(t, file)
		readOnly(t, filepath.Dir(file))
	})(t)
	config.PersistInStorage("org")

	err := CheckStorage(t.Context(), config)
	config.Set("org", "other-org")

	assert.ErrorContains(t, err, answerCannotLock)
	content, readErr := os.ReadFile(file)
	require.NoError(t, readErr)
	assert.JSONEq(t, `{"org":"other-org"}`, string(content), "Set overwrites the file in place without the lock")
}

func Test_Set_KeepsAValueInMemoryWhenTheFileCannotBeWritten(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions that bind the user")
	}
	config, file := pinnedFile("snyk.json", func(t *testing.T, file string) {
		t.Helper()
		writeFile(`{"org":"my-org"}`, 0o400)(t, file)
		readOnly(t, filepath.Dir(file))
	})(t)
	config.PersistInStorage("org")

	config.Set("org", "other-org")

	assert.Equal(t, "other-org", config.GetString("org"), "the value is kept in memory and no error reaches the caller")
	content, err := os.ReadFile(file)
	require.NoError(t, err)
	assert.JSONEq(t, `{"org":"my-org"}`, string(content))
}

// checkedErrors are the errors a caller tells apart with errors.Is. A busy lock must not match context.DeadlineExceeded,
// which a host maps to its own exit code.
var checkedErrors = []error{
	ErrNoStorage, ErrNoHomeDirectory, ErrPinnedFileUnusable, ErrStorageUnwritable, ErrStorageBusy,
	context.DeadlineExceeded, context.Canceled,
}

func assertCheckStorageAnswer(t *testing.T, want storageAnswer, err error) {
	t.Helper()
	if want.err == "" {
		assert.NoError(t, err)
		return
	}
	require.Error(t, err)
	assert.Equal(t, want.err, err.Error())
	for _, target := range checkedErrors {
		assert.Equal(t, slices.Contains(want.is, target), errors.Is(err, target), "errors.Is(err, %q)", target)
	}
	if want.cause != nil {
		assert.True(t, want.cause(err), "the CheckStorage error keeps its underlying error")
	}
	if want.logged == "" {
		return
	}
	if slices.Contains(want.is, ErrPinnedFileUnusable) {
		assert.Contains(t, err.Error(), want.logged, "the CheckStorage error carries the reason NewWithOpts logged")
	} else {
		assert.NotContains(t, err.Error(), want.logged, "the CheckStorage error does not repeat the log")
	}
}

func isPermissionError(err error) bool { return errors.Is(err, fs.ErrPermission) }

func isJSONSyntaxError(err error) bool { return errors.As(err, new(*json.SyntaxError)) }

// homeNotDefined is how os.UserHomeDir reports an unset home directory.
func homeNotDefined() string {
	switch runtime.GOOS {
	case "windows":
		return "%userprofile% is not defined"
	case "plan9":
		return "$home is not defined"
	default:
		return "$HOME is not defined"
	}
}

// quotedPlaceholder is a quoted path in an expected message, which the error quotes as %q does.
var quotedPlaceholder = regexp.MustCompile(`"[^"]*<(home|store|dir)>[^"]*"`)

// expectedMessage fills in the placeholders of an expected CheckStorage message: <home> is the home directory, <store>
// its configstore directory, <dir> the directory of file, and <read storage> the error of reading the file of the
// storage of config, whose text differs per platform. Paths are written with "/".
func expectedMessage(msg string, config Configuration, file string) string {
	home := os.Getenv("HOME")
	paths := strings.NewReplacer("<home>", home, "<store>", filepath.Join(home, ".config", "configstore"), "<dir>", filepath.Dir(file))
	msg = quotedPlaceholder.ReplaceAllStringFunc(msg, func(quoted string) string {
		return strconv.Quote(paths.Replace(filepath.FromSlash(quoted[1 : len(quoted)-1])))
	})
	msg = paths.Replace(filepath.FromSlash(msg))
	if storage, ok := config.GetStorage().(*JsonStorage); ok && strings.Contains(msg, "<read storage>") {
		_, err := os.ReadFile(storage.path)
		msg = strings.ReplaceAll(msg, "<read storage>", fmt.Sprint(err))
	}
	return msg
}

func assertFileAfterCheck(t *testing.T, file string, want storageAnswer) {
	t.Helper()
	info, err := os.Stat(file)
	if want.absent {
		assert.ErrorIs(t, err, os.ErrNotExist, "CheckStorage leaves no file")
		return
	}
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, want.fileMode, info.Mode().Perm(), "file mode after CheckStorage")
	}
	if want.keeps != "" && info.Mode().Perm()&0o400 != 0 {
		content, readErr := os.ReadFile(file)
		require.NoError(t, readErr)
		assert.Equal(t, want.keeps, string(content), "file content after CheckStorage")
	}
}

// defaultFile gives a configuration of the default file in an empty home directory, from an empty working directory.
// prepare, when not nil, creates what the row needs at the path of the default file before the configuration reads it.
func defaultFile(prepare func(t *testing.T, file string)) func(t *testing.T) (Configuration, string) {
	return func(t *testing.T) (Configuration, string) {
		t.Helper()
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		t.Chdir(t.TempDir())
		file := filepath.Join(home, ".config", "configstore", "snyk.json")
		if prepare != nil {
			prepare(t, file)
		}
		return NewWithOpts(WithFiles("snyk")), file
	}
}

func withHome(home string) func(t *testing.T) (Configuration, string) {
	return func(t *testing.T) (Configuration, string) {
		t.Helper()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		workingDir := t.TempDir()
		t.Chdir(workingDir)
		// nothing may be written to the working directory instead
		return NewWithOpts(WithFiles("snyk")), filepath.Join(workingDir, "snyk.json")
	}
}

// homeOf returns the home directory of the default file.
func homeOf(file string) string {
	return filepath.Dir(filepath.Dir(filepath.Dir(file)))
}

// pinnedFile pins name, joined onto a temporary directory, from an empty working directory and home directory.
func pinnedFile(name string, prepare func(t *testing.T, file string)) func(t *testing.T) (Configuration, string) {
	return func(t *testing.T) (Configuration, string) {
		t.Helper()
		file := filepath.Join(t.TempDir(), name)
		if prepare != nil {
			prepare(t, file)
		}
		return pinnedPath(func(*testing.T, string) string { return file })(t)
	}
}

// pinnedPath pins the path that path returns for a temporary directory. It returns the file the row checks: the pinned
// file when the path is valid, snyk.json in the working directory for a relative path, and snyk.json in the temporary
// directory for any other rejected path. A rejected path must create neither.
func pinnedPath(path func(t *testing.T, dir string) string) func(t *testing.T) (Configuration, string) {
	return func(t *testing.T) (Configuration, string) {
		t.Helper()
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		workingDir := t.TempDir()
		t.Chdir(workingDir)
		dir := t.TempDir()
		p := path(t, dir)
		file := filepath.Join(dir, "snyk.json")
		switch {
		case !filepath.IsAbs(p):
			file = filepath.Join(workingDir, "snyk.json")
		case validatePinnedFile(p) == nil:
			file = p
		}
		return NewWithOpts(WithPinnedFile(p)), file
	}
}

func noFiles(attach func(c Configuration, file string)) func(t *testing.T) (Configuration, string) {
	return func(t *testing.T) (Configuration, string) {
		t.Helper()
		config := NewWithOpts()
		if attach == nil {
			return config, ""
		}
		file := filepath.Join(t.TempDir(), "snyk.json")
		attach(config, file)
		return config, file
	}
}

func writeFile(content string, mode os.FileMode) func(t *testing.T, file string) {
	return func(t *testing.T, file string) {
		t.Helper()
		require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o700))
		require.NoError(t, os.WriteFile(file, []byte(content), 0o600))
		require.NoError(t, os.Chmod(file, mode))
		t.Cleanup(func() { assert.NoError(t, os.Chmod(file, 0o600)) })
	}
}

// readOnly makes dir read-only for the rest of the test, so the temporary directory can still be removed.
func readOnly(t *testing.T, dir string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { assert.NoError(t, os.Chmod(dir, 0o700)) })
}

// holdLock takes the lock of file through another storage, as another process does, for the rest of the test.
func holdLock(t *testing.T, file string) {
	t.Helper()
	holder := NewJsonStorage(file)
	require.NoError(t, holder.Lock(t.Context(), 10*time.Millisecond))
	t.Cleanup(func() { assert.NoError(t, holder.Unlock()) })
}
