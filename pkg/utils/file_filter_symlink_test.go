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
				[]string{filepath.Join(tc.root, "secret.js"), filepath.Join(tc.root, "keep.txt"), filepath.Join(tc.root, "sub", "deep.txt"), filepath.Join(tc.root, "nested-link.txt"), filepath.Join(tc.root, "nested-dir-link", "deep.txt"), filepath.Join(tc.root, ".gitignore")},
				drainFilteredFiles(t, rf.GetAllFiles()),
			)
			assert.ElementsMatch(t,
				[]string{filepath.Join(tc.root, "keep.txt"), filepath.Join(tc.root, "sub", "deep.txt"), filepath.Join(tc.root, "nested-link.txt"), filepath.Join(tc.root, "nested-dir-link", "deep.txt"), filepath.Join(tc.root, ".gitignore")},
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
	t.Run("nested symlinked dir with rules and .git", func(t *testing.T) {
		root := t.TempDir()
		ext := t.TempDir()
		ext2 := t.TempDir()
		chainMid := filepath.Join(t.TempDir(), "mid")
		gitTarget := t.TempDir()
		createFileInPath(t, filepath.Join(root, "skip.tmp"), []byte("x"))
		createFileInPath(t, filepath.Join(ext, ".gitignore"), []byte("/skip.tmp\n"))
		createFileInPath(t, filepath.Join(ext, "keep.go"), []byte("x"))
		createFileInPath(t, filepath.Join(ext, "skip.tmp"), []byte("x"))
		createFileInPath(t, filepath.Join(ext, "sub", "deep.go"), []byte("x"))
		createFileInPath(t, filepath.Join(ext, "sub", "skip.tmp"), []byte("x"))
		createFileInPath(t, filepath.Join(ext, "dirA", "a.go"), []byte("x"))
		createFileInPath(t, filepath.Join(ext, "dirB", "b.go"), []byte("x"))
		createFileInPath(t, filepath.Join(ext, ".git", "HEAD"), []byte("x"))
		createFileInPath(t, filepath.Join(ext, ".git", "config"), []byte("x"))
		createFileInPath(t, filepath.Join(ext, ".git", "hooks", "pre-commit"), []byte("x"))
		createFileInPath(t, filepath.Join(root, "sub", ".git", "objects", "obj"), []byte("x"))
		createFileInPath(t, filepath.Join(ext2, "inner.go"), []byte("x"))
		createFileInPath(t, filepath.Join(gitTarget, "HEAD"), []byte("x"))
		createSymlink(t, filepath.Join("..", "dirB"), filepath.Join(ext, "dirA", "to-b"))
		createSymlink(t, ext2, chainMid)
		createSymlink(t, chainMid, filepath.Join(ext, "inner-link"))
		createSymlink(t, ext, filepath.Join(root, "ext-link"))
		createSymlink(t, filepath.Join(ext, ".git"), filepath.Join(root, "git-alias"))
		createSymlink(t, filepath.Join(ext, ".git", "config"), filepath.Join(root, "git-cfg"))
		createSymlink(t, filepath.Join(ext, ".git", "hooks"), filepath.Join(root, "git-hooks"))
		createSymlink(t, filepath.Join(root, "sub", ".git", "objects"), filepath.Join(root, "git-objects"))
		createSymlink(t, gitTarget, filepath.Join(root, ".git"))

		rf := NewFileFilter(root, &logger, opt, WithMetrics(recorder))
		allFiles := drainFilteredFiles(t, rf.GetAllFiles())
		assert.ElementsMatch(t, []string{
			filepath.Join(root, "skip.tmp"),
			filepath.Join(root, "ext-link", ".gitignore"),
			filepath.Join(root, "ext-link", "keep.go"),
			filepath.Join(root, "ext-link", "skip.tmp"),
			filepath.Join(root, "ext-link", "sub", "deep.go"),
			filepath.Join(root, "ext-link", "sub", "skip.tmp"),
			filepath.Join(root, "ext-link", "dirA", "a.go"),
			filepath.Join(root, "ext-link", "dirA", "to-b", "b.go"),
			filepath.Join(root, "ext-link", "dirB", "b.go"),
			filepath.Join(root, "ext-link", "inner-link", "inner.go"),
		}, allFiles)

		globs, err := rf.GetRules([]string{".gitignore"})
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{
			filepath.Join(root, "skip.tmp"),
			filepath.Join(root, "ext-link", ".gitignore"),
			filepath.Join(root, "ext-link", "keep.go"),
			filepath.Join(root, "ext-link", "sub", "deep.go"),
			filepath.Join(root, "ext-link", "sub", "skip.tmp"),
			filepath.Join(root, "ext-link", "dirA", "a.go"),
			filepath.Join(root, "ext-link", "dirA", "to-b", "b.go"),
			filepath.Join(root, "ext-link", "dirB", "b.go"),
			filepath.Join(root, "ext-link", "inner-link", "inner.go"),
		}, drainFilteredFiles(t, rf.GetFilteredFiles(rf.GetAllFiles(), globs)))

		noGitOpt := WithConfig(newTestConfig(map[string]bool{
			FF_FILE_FILTER_FOLLOW_SYMLINKS: true,
			FF_FILE_FILTER_GIT_SEMANTICS:   false,
		}))
		noGitFiles := drainFilteredFiles(t, NewFileFilter(root, &log.Logger, noGitOpt).GetAllFiles())
		assert.Contains(t, noGitFiles, filepath.Join(root, ".git", "HEAD"))
		assert.Contains(t, noGitFiles, filepath.Join(root, "git-cfg"))
		assert.Contains(t, noGitFiles, filepath.Join(root, "git-objects", "obj"))
	})
	t.Run("upward symlinks inside symlinked root and external symlinked dir", func(t *testing.T) {
		parent := t.TempDir()
		realRoot := filepath.Join(parent, "repo")
		extParent := t.TempDir()
		extDir := filepath.Join(extParent, "ext")
		createFileInPath(t, filepath.Join(parent, "outside-root.txt"), []byte("x"))
		createFileInPath(t, filepath.Join(realRoot, "in-root.txt"), []byte("x"))
		createFileInPath(t, filepath.Join(extParent, "outside-ext.txt"), []byte("x"))
		createFileInPath(t, filepath.Join(extDir, "in-ext.txt"), []byte("x"))
		createSymlink(t, "..", filepath.Join(realRoot, "up-root"))
		createSymlink(t, "..", filepath.Join(extDir, "up-ext"))
		createSymlink(t, extDir, filepath.Join(realRoot, "ext-link"))
		rootLink := filepath.Join(t.TempDir(), "root-link")
		createSymlink(t, realRoot, rootLink)

		files := drainFilteredFiles(t, NewFileFilter(rootLink, &log.Logger, opt).GetAllFiles())
		assert.ElementsMatch(t, []string{
			filepath.Join(rootLink, "in-root.txt"),
			filepath.Join(rootLink, "ext-link", "in-ext.txt"),
		}, files)
	})
	t.Run("cycles, duplicate targets, and broken symlinks", func(t *testing.T) {
		parent := t.TempDir()
		root := filepath.Join(parent, "repo")
		shared := t.TempDir()
		createFileInPath(t, filepath.Join(parent, "outside.txt"), []byte("x"))
		createFileInPath(t, filepath.Join(root, "a-dir", "f.txt"), []byte("x"))
		createFileInPath(t, filepath.Join(root, "dirA", "a.txt"), []byte("x"))
		createFileInPath(t, filepath.Join(root, "dirB", "b.txt"), []byte("x"))
		createFileInPath(t, filepath.Join(root, "sub", "nested", "real.txt"), []byte("x"))
		createFileInPath(t, filepath.Join(shared, "x.txt"), []byte("x"))
		createSymlink(t, ".", filepath.Join(root, "self"))
		createSymlink(t, "..", filepath.Join(root, "up-root"))
		createSymlink(t, "..", filepath.Join(root, "sub", "nested", "up-sub"))
		createSymlink(t, filepath.Join("..", "dirB"), filepath.Join(root, "dirA", "to-b"))
		createSymlink(t, filepath.Join("..", "dirA"), filepath.Join(root, "dirB", "to-a"))
		createSymlink(t, "a-dir", filepath.Join(root, "z-link"))
		a, b := filepath.Join(root, "loop-a"), filepath.Join(root, "loop-b")
		createSymlink(t, b, a)
		createSymlink(t, a, b)
		createSymlink(t, filepath.Join(t.TempDir(), "missing"), filepath.Join(root, "broken"))
		createSymlink(t, shared, filepath.Join(root, "dup-a"))
		createSymlink(t, shared, filepath.Join(root, "dup-b"))

		subRecorder := metrics.NewRecorderFake()
		files := drainFilteredFiles(t, NewFileFilter(root, &log.Logger, opt, WithMetrics(subRecorder)).GetAllFiles())
		assert.ElementsMatch(t, []string{
			filepath.Join(root, "a-dir", "f.txt"),
			filepath.Join(root, "z-link", "f.txt"),
			filepath.Join(root, "dirA", "a.txt"),
			filepath.Join(root, "dirA", "to-b", "b.txt"),
			filepath.Join(root, "dirB", "b.txt"),
			filepath.Join(root, "dirB", "to-a", "a.txt"),
			filepath.Join(root, "sub", "nested", "real.txt"),
			filepath.Join(root, "dup-a", "x.txt"),
		}, files)
		assert.Empty(t, recordedMetrics(t, subRecorder))
	})
	t.Run("relative root with absolute cycle and mixed duplicate targets", func(t *testing.T) {
		parent := t.TempDir()
		root := filepath.Join(parent, "repo")
		shared := filepath.Join(parent, "shared")
		createFileInPath(t, filepath.Join(root, "real.txt"), []byte("x"))
		createFileInPath(t, filepath.Join(root, ".git", "hooks", "pre-commit"), []byte("x"))
		createFileInPath(t, filepath.Join(shared, "x.txt"), []byte("x"))
		createSymlink(t, root, filepath.Join(root, "abs-self"))
		createSymlink(t, filepath.Join(".git", "hooks"), filepath.Join(root, "hooks-link"))
		createSymlink(t, filepath.Join("..", "shared"), filepath.Join(root, "dup-rel"))
		createSymlink(t, shared, filepath.Join(root, "dup-abs"))

		t.Chdir(root)
		files := drainFilteredFiles(t, NewFileFilter(".", &log.Logger, opt).GetAllFiles())
		assert.ElementsMatch(t, []string{"real.txt", filepath.Join("dup-abs", "x.txt")}, files)
	})
	tree := createSymlinkTree(t)
	tf := NewFileFilter(tree, &logger, opt, WithMetrics(recorder))
	walked := []string{filepath.Join(tree, "real.js"), filepath.Join(tree, "real-dir", "file.js"), filepath.Join(tree, "linked_vuln.js"), filepath.Join(tree, "inside-link.js"), filepath.Join(tree, "linked-dir", "file.js")}
	assert.ElementsMatch(t, walked, drainFilteredFiles(t, tf.GetAllFiles()))
	assert.ElementsMatch(t, walked, drainFilteredFiles(t, tf.GetFilteredFiles(filesChannel(walked), []string{"**/.git/**"})))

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
