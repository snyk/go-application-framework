package utils

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if errors.Is(err, errWindowsPrivilegeNotHeld) {
			t.Skip("creating symlinks on Windows needs Developer Mode or administrator rights")
		}
		require.NoError(t, err)
	}
}

// createSymlinkTree creates real.js and real-dir/file.js below root, plus a link to a file outside
// root, a link to real.js and a link to real-dir.
func createSymlinkTree(t *testing.T) string {
	t.Helper()

	root := t.TempDir()
	outside := t.TempDir()
	createFileInPath(t, filepath.Join(root, "real.js"), []byte("x"))
	createFileInPath(t, filepath.Join(root, "real-dir", "file.js"), []byte("x"))
	createFileInPath(t, filepath.Join(outside, "vuln.js"), []byte("x"))
	symlinkOrSkip(t, filepath.Join(outside, "vuln.js"), filepath.Join(root, "linked_vuln.js"))
	symlinkOrSkip(t, "real.js", filepath.Join(root, "inside-link.js"))
	symlinkOrSkip(t, "real-dir", filepath.Join(root, "linked-dir"))

	return root
}

func gitSemanticsStates() map[string]FileFilterOption {
	return map[string]FileFilterOption{
		"git semantics on":  WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_GIT_SEMANTICS: true})),
		"git semantics off": WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_GIT_SEMANTICS: false})),
	}
}

func TestGetAllFiles_ListsSymlinkEntriesWithoutFollowingThem(t *testing.T) {
	for name, option := range gitSemanticsStates() {
		t.Run(name, func(t *testing.T) {
			root := createSymlinkTree(t)

			files := drainFilteredFiles(t, NewFileFilter(root, &log.Logger, option).GetAllFiles())

			assert.ElementsMatch(t, []string{
				filepath.Join(root, "real.js"),
				filepath.Join(root, "real-dir", "file.js"),
				filepath.Join(root, "inside-link.js"),
				filepath.Join(root, "linked-dir"),
				filepath.Join(root, "linked_vuln.js"),
			}, files)
		})
	}
}

func TestGetRules_ReadsSymlinkedRuleFile(t *testing.T) {
	for name, option := range gitSemanticsStates() {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			rules := filepath.Join(t.TempDir(), "rules")
			createFileInPath(t, rules, []byte("*.js\n"))
			symlinkOrSkip(t, rules, filepath.Join(root, ".gitignore"))
			createFileInPath(t, filepath.Join(root, "a.js"), []byte("x"))
			createFileInPath(t, filepath.Join(root, "b.txt"), []byte("x"))
			fileFilter := NewFileFilter(root, &log.Logger, option)

			globs, err := fileFilter.GetRules([]string{".gitignore"})
			require.NoError(t, err)

			assert.ElementsMatch(t, []string{filepath.Join(root, ".gitignore"), filepath.Join(root, "b.txt")},
				drainFilteredFiles(t, fileFilter.GetFilteredFiles(fileFilter.GetAllFiles(), globs)))
		})
	}
}

func TestGetRules_FailsOnUnreadableSymlinkedRuleFile(t *testing.T) {
	cases := map[string]func(t *testing.T, root string) string{
		"broken link": func(t *testing.T, root string) string {
			t.Helper()
			return filepath.Join(root, "missing")
		},
		"link to a folder": func(t *testing.T, root string) string {
			t.Helper()
			folder := filepath.Join(root, "folder")
			require.NoError(t, os.Mkdir(folder, 0o755))
			return folder
		},
	}

	for name, target := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			symlinkOrSkip(t, target(t, root), filepath.Join(root, ".gitignore"))

			_, err := NewFileFilter(root, &log.Logger).GetRules([]string{".gitignore"})

			assert.Error(t, err)
		})
	}
}

func TestGetFilteredFiles_KeepsSymlinkEntries(t *testing.T) {
	for name, option := range gitSemanticsStates() {
		t.Run(name, func(t *testing.T) {
			root := createSymlinkTree(t)
			fileFilter := NewFileFilter(root, &log.Logger, option)
			globs := []string{"**/.git/**"}

			inputs := []string{
				filepath.Join(root, "real.js"),
				filepath.Join(root, "real-dir", "file.js"),
				filepath.Join(root, "linked_vuln.js"),
				filepath.Join(root, "inside-link.js"),
				filepath.Join(root, "linked-dir"),
				filepath.Join(root, "linked-dir", "file.js"),
				filepath.Join(root, "missing.js"),
			}

			for _, input := range inputs {
				t.Run(strings.TrimPrefix(input, root+string(filepath.Separator)), func(t *testing.T) {
					got := drainFilteredFiles(t, fileFilter.GetFilteredFiles(filesChannel([]string{input}), globs))
					assert.Equal(t, []string{input}, got)
				})
			}

			assert.ElementsMatch(t, inputs, drainFilteredFiles(t, fileFilter.GetFilteredFiles(filesChannel(inputs), globs)))
		})
	}
}
