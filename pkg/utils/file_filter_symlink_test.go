package utils

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/metrics"
)

func createSymlink(t *testing.T, target, link string) {
	t.Helper()
	require.NoError(t, os.Symlink(target, link), "creating symlinks on Windows needs Developer Mode or administrator rights")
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
	createSymlink(t, filepath.Join(outside, "vuln.js"), filepath.Join(root, "linked_vuln.js"))
	createSymlink(t, "real.js", filepath.Join(root, "inside-link.js"))
	createSymlink(t, "real-dir", filepath.Join(root, "linked-dir"))

	return root
}

func gitSemanticsStates() map[string]FileFilterOption {
	return map[string]FileFilterOption{
		"git semantics on":  WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_GIT_SEMANTICS: true})),
		"git semantics off": WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_GIT_SEMANTICS: false})),
	}
}

// requireLoggedAndCounted decodes the logs as JSON, as zerolog escapes the backslashes of Windows paths.
func requireLoggedAndCounted(t *testing.T, logs *bytes.Buffer, recorder *metrics.RecorderFake, expected ...string) {
	t.Helper()

	var logged, want []string
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var entry struct{ Level, Error string }
		require.NoError(t, json.Unmarshal([]byte(line), &entry))
		assert.Equal(t, "debug", entry.Level)
		logged = append(logged, entry.Error)
	}
	for _, path := range expected {
		want = append(want, (&symlinkError{Path: path}).Error())
	}
	assert.ElementsMatch(t, want, logged)
	recorded := recordedMetrics(t, recorder)
	require.Len(t, recorded, 1)
	for _, m := range recorded {
		assert.Equal(t, len(expected), m.ints[metricSkippedSymlinkCount])
	}
}

func TestGetAllFiles_SkipsSymlinks(t *testing.T) {
	for name, option := range gitSemanticsStates() {
		t.Run(name, func(t *testing.T) {
			root := createSymlinkTree(t)
			recorder := newMetricsRecorder(t)
			var logs bytes.Buffer
			logger := zerolog.New(zerolog.SyncWriter(&logs))
			fileFilter := NewFileFilter(root, &logger, option, WithMetrics(recorder))

			files := drainFilteredFiles(t, fileFilter.GetAllFiles())

			assert.ElementsMatch(t, []string{filepath.Join(root, "real.js"), filepath.Join(root, "real-dir", "file.js")}, files)
			reported := []string{filepath.Join(root, "linked_vuln.js"), filepath.Join(root, "inside-link.js"), filepath.Join(root, "linked-dir")}
			requireLoggedAndCounted(t, &logs, recorder, reported...)
		})
	}
}

func TestFileFilter_ReportsSkippedSymlinksOnEveryScan(t *testing.T) {
	for name, option := range gitSemanticsStates() {
		t.Run(name, func(t *testing.T) {
			root := createSymlinkTree(t)
			recorder := newMetricsRecorder(t)
			var logs bytes.Buffer
			logger := zerolog.New(zerolog.SyncWriter(&logs))
			fileFilter := NewFileFilter(root, &logger, option, WithMetrics(recorder))
			reported := []string{filepath.Join(root, "linked_vuln.js"), filepath.Join(root, "inside-link.js"), filepath.Join(root, "linked-dir")}

			for scan := 1; scan <= 2; scan++ {
				rules, err := fileFilter.GetRules([]string{".gitignore"})
				require.NoError(t, err)
				drainFilteredFiles(t, fileFilter.GetFilteredFiles(fileFilter.GetAllFiles(), rules))

				requireLoggedAndCounted(t, &logs, recorder, slices.Repeat(reported, scan)...)
			}
		})
	}
}

func TestGetRules_IgnoresSymlinkedRuleFile(t *testing.T) {
	for name, option := range gitSemanticsStates() {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			rules := filepath.Join(t.TempDir(), "rules")
			createFileInPath(t, rules, []byte("*.js\n"))
			createSymlink(t, rules, filepath.Join(root, ".gitignore"))
			createFileInPath(t, filepath.Join(root, "a.js"), []byte("x"))
			recorder := newMetricsRecorder(t)
			var logs bytes.Buffer
			logger := zerolog.New(zerolog.SyncWriter(&logs))
			fileFilter := NewFileFilter(root, &logger, option, WithMetrics(recorder))

			globs, err := fileFilter.GetRules([]string{".gitignore"})
			require.NoError(t, err)

			assert.Equal(t, []string{"**/.git/**"}, globs)
			assert.Equal(t, []string{filepath.Join(root, "a.js")}, drainFilteredFiles(t, fileFilter.GetFilteredFiles(fileFilter.GetAllFiles(), globs)))
			requireLoggedAndCounted(t, &logs, recorder, filepath.Join(root, ".gitignore"))
		})
	}
}

func TestGetFilteredFiles_ExcludesSymlinks(t *testing.T) {
	for name, option := range gitSemanticsStates() {
		t.Run(name, func(t *testing.T) {
			root := createSymlinkTree(t)
			createFileInPath(t, filepath.Join(root, "real-dir", "nested", "deep.js"), []byte("x"))
			createSymlink(t, "nested", filepath.Join(root, "real-dir", "nested-link"))
			recorder := newMetricsRecorder(t)
			var logs bytes.Buffer
			logger := zerolog.New(zerolog.SyncWriter(&logs))
			fileFilter := NewFileFilter(root, &logger, option, WithMetrics(recorder))
			globs := []string{"**/.git/**"}
			sep := string(os.PathSeparator)
			perCase := NewFileFilter(root, &log.Logger, option)

			cases := []struct {
				input string
				kept  bool
			}{
				{input: filepath.Join(root, "real.js"), kept: true},
				{input: filepath.Join(root, "real-dir", "file.js"), kept: true},
				{input: filepath.Join(root, "linked_vuln.js")},
				{input: filepath.Join(root, "inside-link.js")},
				{input: filepath.Join(root, "linked-dir")},
				{input: filepath.Join(root, "linked-dir", "file.js")},
				{input: filepath.Join(root, "linked-dir", "nested", "deep.js")},
				{input: filepath.Join(root, "linked-dir", "nested-link", "deep.js")},
				{input: root + sep + "." + sep + "linked-dir" + sep + "file.js"},
				{input: root + sep + sep + "inside-link.js"},
				{input: filepath.Join(root, "missing.js"), kept: true},
			}

			var inputs, expected []string
			for _, tc := range cases {
				inputs = append(inputs, tc.input)
				if tc.kept {
					expected = append(expected, tc.input)
				}
				t.Run(filepath.Base(tc.input), func(t *testing.T) {
					got := drainFilteredFiles(t, perCase.GetFilteredFiles(filesChannel([]string{tc.input}), globs))
					assert.Equal(t, tc.kept, len(got) == 1, "%s returned %q", tc.input, got)
				})
			}

			assert.ElementsMatch(t, expected, drainFilteredFiles(t, fileFilter.GetFilteredFiles(filesChannel(inputs), globs)))
			// A file below symlinked folders is reported as the topmost one, once, however many of its files are offered
			// and however unclean the paths are.
			reported := []string{filepath.Join(root, "linked_vuln.js"), filepath.Join(root, "inside-link.js"), filepath.Join(root, "linked-dir")}
			requireLoggedAndCounted(t, &logs, recorder, reported...)
		})
	}
}

func TestGetFilteredFiles_ReportsSymlinkOnceUnderConcurrency(t *testing.T) {
	for name, option := range gitSemanticsStates() {
		t.Run(name, func(t *testing.T) {
			root := createSymlinkTree(t)
			link := filepath.Join(root, "inside-link.js")
			inputs := slices.Repeat([]string{link, filepath.Join(root, "linked-dir", "file.js")}, 50)
			recorder := newMetricsRecorder(t)
			var logs bytes.Buffer
			logger := zerolog.New(zerolog.SyncWriter(&logs))
			fileFilter := NewFileFilter(root, &logger, option, WithMetrics(recorder), WithThreadNumber(8))

			assert.Empty(t, drainFilteredFiles(t, fileFilter.GetFilteredFiles(filesChannel(inputs), nil)))
			assert.Empty(t, drainFilteredFiles(t, fileFilter.GetFilteredFiles(filesChannel(inputs), nil)))

			requireLoggedAndCounted(t, &logs, recorder, link, filepath.Join(root, "linked-dir"), link, filepath.Join(root, "linked-dir"))
		})
	}
}

func symlinkedRoots(t *testing.T) []struct{ name, root string } {
	t.Helper()
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	createFileInPath(t, filepath.Join(target, "secret.js"), []byte("x"))
	createFileInPath(t, filepath.Join(target, "keep.txt"), []byte("x"))
	createFileInPath(t, filepath.Join(target, "sub", "deep.txt"), []byte("x"))
	createFileInPath(t, filepath.Join(target, ".gitignore"), []byte("*.js\n"))
	createSymlink(t, "keep.txt", filepath.Join(target, "nested-link.txt"))
	createSymlink(t, "sub", filepath.Join(target, "nested-dir-link"))
	link := filepath.Join(dir, "link")
	createSymlink(t, target, link)
	sep := string(os.PathSeparator)
	return []struct{ name, root string }{
		{name: "symlinked root", root: link},
		{name: "symlinked root with trailing separator", root: link + sep},
		{name: "symlinked root with trailing dot", root: link + sep + "."},
	}
}

func TestGetRules_SymlinkedRoot(t *testing.T) {
	sep := string(os.PathSeparator)
	for name, option := range gitSemanticsStates() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range symlinkedRoots(t) {
				t.Run(tc.name, func(t *testing.T) {
					recorder := newMetricsRecorder(t)
					var logs bytes.Buffer
					logger := zerolog.New(zerolog.SyncWriter(&logs))
					fileFilter := NewFileFilter(tc.root, &logger, option, WithMetrics(recorder))
					globs, err := fileFilter.GetRules([]string{".gitignore"})
					require.NoError(t, err)
					assert.ElementsMatch(t,
						[]string{filepath.Join(tc.root, "keep.txt"), filepath.Join(tc.root, "sub", "deep.txt"), filepath.Join(tc.root, ".gitignore")},
						drainFilteredFiles(t, fileFilter.GetFilteredFiles(fileFilter.GetAllFiles(), globs)),
					)
					reported := []string{filepath.Join(tc.root, "nested-link.txt"), filepath.Join(tc.root, "nested-dir-link")}
					requireLoggedAndCounted(t, &logs, recorder, reported...)

					direct := []string{
						filepath.Join(tc.root, "sub", "deep.txt"),
						filepath.Clean(tc.root) + sep + "." + sep + "keep.txt",
						filepath.Join(tc.root, "nested-link.txt"),
						filepath.Join(tc.root, "nested-dir-link", "deep.txt"),
					}
					assert.ElementsMatch(t,
						[]string{filepath.Join(tc.root, "sub", "deep.txt"), filepath.Clean(tc.root) + sep + "." + sep + "keep.txt"},
						drainFilteredFiles(t, fileFilter.GetFilteredFiles(filesChannel(direct), globs)),
					)
					requireLoggedAndCounted(t, &logs, recorder, slices.Repeat(reported, 2)...)
				})
			}
		})
	}
}

func TestGetAllFiles_SymlinkedRoot(t *testing.T) {
	for name, option := range gitSemanticsStates() {
		t.Run(name, func(t *testing.T) {
			for _, tc := range symlinkedRoots(t) {
				t.Run(tc.name, func(t *testing.T) {
					recorder := newMetricsRecorder(t)
					var logs bytes.Buffer
					logger := zerolog.New(&logs)
					fileFilter := NewFileFilter(tc.root, &logger, option, WithMetrics(recorder))
					assert.ElementsMatch(t,
						[]string{filepath.Join(tc.root, "secret.js"), filepath.Join(tc.root, "keep.txt"), filepath.Join(tc.root, "sub", "deep.txt"), filepath.Join(tc.root, ".gitignore")},
						drainFilteredFiles(t, fileFilter.GetAllFiles()),
					)
					requireLoggedAndCounted(t, &logs, recorder, filepath.Join(tc.root, "nested-link.txt"), filepath.Join(tc.root, "nested-dir-link"))
				})
			}
			t.Run("symlink to regular file at root", func(t *testing.T) {
				dir := t.TempDir()
				realFile := filepath.Join(dir, "real.txt")
				createFileInPath(t, realFile, []byte("x"))
				fileLink := filepath.Join(dir, "file-link.txt")
				createSymlink(t, realFile, fileLink)
				assert.Empty(t, drainFilteredFiles(t, NewFileFilter(fileLink, &log.Logger, option).GetAllFiles()))
			})
			t.Run("broken symlinked root", func(t *testing.T) {
				broken := filepath.Join(t.TempDir(), "broken")
				createSymlink(t, filepath.Join(t.TempDir(), "missing"), broken)
				assert.Empty(t, drainFilteredFiles(t, NewFileFilter(broken, &log.Logger, option).GetAllFiles()))
				assert.Empty(t, drainFilteredFiles(t, NewFileFilter(broken+string(os.PathSeparator), &log.Logger, option).GetAllFiles()))
			})
			t.Run("symlink cycle at root", func(t *testing.T) {
				dir := t.TempDir()
				a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
				createSymlink(t, b, a)
				createSymlink(t, a, b)
				assert.Empty(t, drainFilteredFiles(t, NewFileFilter(a, &log.Logger, option).GetAllFiles()))
				assert.Empty(t, drainFilteredFiles(t, NewFileFilter(a+string(os.PathSeparator), &log.Logger, option).GetAllFiles()))
			})
		})
	}
}

func TestGetAllFiles_RealRootWithTrailingSeparator(t *testing.T) {
	for name, option := range gitSemanticsStates() {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			createFileInPath(t, filepath.Join(root, "a.js"), []byte("x"))
			createFileInPath(t, filepath.Join(root, "dir", "b.js"), []byte("x"))
			files := drainFilteredFiles(t, NewFileFilter(root+string(os.PathSeparator), &log.Logger, option).GetAllFiles())
			assert.ElementsMatch(t, []string{filepath.Join(root, "a.js"), filepath.Join(root, "dir", "b.js")}, files)
		})
	}
}

func TestFollowSymlinks(t *testing.T) {
	opt := WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_FOLLOW_SYMLINKS: true}))
	recorder := newMetricsRecorder(t)
	var logs bytes.Buffer
	logger := zerolog.New(zerolog.SyncWriter(&logs))
	for _, tc := range symlinkedRoots(t) {
		t.Run(tc.name, func(t *testing.T) {
			rf := NewFileFilter(tc.root, &logger, opt, WithMetrics(recorder))
			globs, err := rf.GetRules([]string{".gitignore"})
			require.NoError(t, err)
			assert.ElementsMatch(t,
				[]string{filepath.Join(tc.root, "secret.js"), filepath.Join(tc.root, "keep.txt"), filepath.Join(tc.root, "sub", "deep.txt"), filepath.Join(tc.root, "nested-link.txt"), filepath.Join(tc.root, "nested-dir-link"), filepath.Join(tc.root, ".gitignore")},
				drainFilteredFiles(t, rf.GetAllFiles()),
			)
			assert.ElementsMatch(t,
				[]string{filepath.Join(tc.root, "keep.txt"), filepath.Join(tc.root, "sub", "deep.txt"), filepath.Join(tc.root, "nested-link.txt"), filepath.Join(tc.root, "nested-dir-link"), filepath.Join(tc.root, ".gitignore")},
				drainFilteredFiles(t, rf.GetFilteredFiles(rf.GetAllFiles(), globs)),
			)
		})
	}
	t.Run("symlink to regular file at root", func(t *testing.T) {
		dir := t.TempDir()
		realFile := filepath.Join(dir, "real.txt")
		createFileInPath(t, realFile, []byte("x"))
		fileLink := filepath.Join(dir, "file-link.txt")
		createSymlink(t, realFile, fileLink)
		assert.Equal(t, []string{fileLink}, drainFilteredFiles(t, NewFileFilter(fileLink, &log.Logger, opt).GetAllFiles()))
	})
	t.Run("broken symlinked root", func(t *testing.T) {
		broken := filepath.Join(t.TempDir(), "broken")
		createSymlink(t, filepath.Join(t.TempDir(), "missing"), broken)
		assert.Empty(t, drainFilteredFiles(t, NewFileFilter(broken, &log.Logger, opt).GetAllFiles()))
		assert.Empty(t, drainFilteredFiles(t, NewFileFilter(broken+string(os.PathSeparator), &log.Logger, opt).GetAllFiles()))
	})
	t.Run("symlink cycle at root", func(t *testing.T) {
		dir := t.TempDir()
		a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
		createSymlink(t, b, a)
		createSymlink(t, a, b)
		assert.Empty(t, drainFilteredFiles(t, NewFileFilter(a, &log.Logger, opt).GetAllFiles()))
		assert.Empty(t, drainFilteredFiles(t, NewFileFilter(a+string(os.PathSeparator), &log.Logger, opt).GetAllFiles()))
	})
	t.Run("symlinked rule file", func(t *testing.T) {
		root := t.TempDir()
		rules := filepath.Join(t.TempDir(), "rules")
		createFileInPath(t, rules, []byte("*.js\n"))
		createSymlink(t, rules, filepath.Join(root, ".gitignore"))
		createFileInPath(t, filepath.Join(root, "a.js"), []byte("x"))
		rf := NewFileFilter(root, &log.Logger, opt)

		globs, err := rf.GetRules([]string{".gitignore"})
		require.NoError(t, err)
		assert.Equal(t, []string{filepath.Join(root, ".gitignore")}, drainFilteredFiles(t, rf.GetFilteredFiles(rf.GetAllFiles(), globs)))
	})
	tree := createSymlinkTree(t)
	tf := NewFileFilter(tree, &logger, opt, WithMetrics(recorder))
	walked := []string{filepath.Join(tree, "real.js"), filepath.Join(tree, "real-dir", "file.js"), filepath.Join(tree, "linked_vuln.js"), filepath.Join(tree, "inside-link.js"), filepath.Join(tree, "linked-dir")}
	assert.ElementsMatch(t, walked, drainFilteredFiles(t, tf.GetAllFiles()))
	filtered := append(walked, filepath.Join(tree, "linked-dir", "file.js"))
	assert.ElementsMatch(t, filtered, drainFilteredFiles(t, tf.GetFilteredFiles(filesChannel(filtered), []string{"**/.git/**"})))

	assert.Empty(t, logs.String())
	recorded := recordedMetrics(t, recorder)
	require.NotEmpty(t, recorded)
	for _, m := range recorded {
		assert.Zero(t, m.ints[metricSkippedSymlinkCount])
	}
}

func TestGetRules_RuleFileStatHandling(t *testing.T) {
	followOpt := WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_FOLLOW_SYMLINKS: true}))

	t.Run("dangling symlinked rule file is skipped", func(t *testing.T) {
		for name, opt := range map[string]FileFilterOption{
			"follow symlinks off": WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_FOLLOW_SYMLINKS: false})),
			"follow symlinks on":  followOpt,
		} {
			t.Run(name, func(t *testing.T) {
				root := t.TempDir()
				createSymlink(t, filepath.Join(t.TempDir(), "missing"), filepath.Join(root, ".gitignore"))
				createFileInPath(t, filepath.Join(root, "a.js"), []byte("x"))

				globs, err := NewFileFilter(root, &log.Logger, opt).GetRules([]string{".gitignore"})
				require.NoError(t, err)
				assert.Equal(t, []string{"**/.git/**"}, globs)
			})
		}
	})

	t.Run("directory named like rule file is skipped", func(t *testing.T) {
		root := t.TempDir()
		require.NoError(t, os.Mkdir(filepath.Join(root, ".gitignore"), 0o755))
		createFileInPath(t, filepath.Join(root, "a.js"), []byte("x"))

		globs, err := NewFileFilter(root, &log.Logger).GetRules([]string{".gitignore"})
		require.NoError(t, err)
		assert.Equal(t, []string{"**/.git/**"}, globs)
	})

	t.Run("symlink to directory named like rule file is skipped when following symlinks", func(t *testing.T) {
		root := t.TempDir()
		targetDir := filepath.Join(t.TempDir(), "dir")
		require.NoError(t, os.Mkdir(targetDir, 0o755))
		createSymlink(t, targetDir, filepath.Join(root, ".gitignore"))
		createFileInPath(t, filepath.Join(root, "a.js"), []byte("x"))

		globs, err := NewFileFilter(root, &log.Logger, followOpt).GetRules([]string{".gitignore"})
		require.NoError(t, err)
		assert.Equal(t, []string{"**/.git/**"}, globs)
	})

	t.Run("non-ErrNotExist Stat error on rule file is returned", func(t *testing.T) {
		root := t.TempDir()
		gitignore := filepath.Join(root, ".gitignore")
		other := filepath.Join(root, "loop")
		createSymlink(t, other, gitignore)
		createSymlink(t, gitignore, other)
		createFileInPath(t, filepath.Join(root, "z.js"), []byte("x"))

		globs, err := NewFileFilter(root, &log.Logger, followOpt).GetRules([]string{".gitignore"})
		require.Error(t, err)
		assert.False(t, errors.Is(err, fs.ErrNotExist), "expected non-ErrNotExist error, got: %v", err)
		assert.Nil(t, globs)
	})
}
