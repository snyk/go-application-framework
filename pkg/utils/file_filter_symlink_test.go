package utils

import (
	"bytes"
	"encoding/json"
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
	require.NoError(t, os.Symlink(target, link))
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
	if trimmed := strings.TrimSpace(logs.String()); trimmed != "" {
		for _, line := range strings.Split(trimmed, "\n") {
			var entry struct{ Level, Error string }
			require.NoError(t, json.Unmarshal([]byte(line), &entry))
			assert.Equal(t, "debug", entry.Level)
			logged = append(logged, entry.Error)
		}
	}
	for _, path := range expected {
		want = append(want, (&symlinkError{Path: path}).Error())
	}
	assert.ElementsMatch(t, want, logged)
	recorded := recordedMetrics(t, recorder)
	if len(expected) == 0 {
		for _, m := range recorded {
			assert.Equal(t, 0, m.ints[metricSkippedSymlinkCount])
		}
		return
	}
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
				t.Run(strings.TrimPrefix(tc.input, root+string(filepath.Separator)), func(t *testing.T) {
					got := drainFilteredFiles(t, perCase.GetFilteredFiles(filesChannel([]string{tc.input}), globs))
					assert.Equal(t, tc.kept, len(got) == 1, "%s returned %q", tc.input, got)
				})
			}

			assert.ElementsMatch(t, expected, drainFilteredFiles(t, fileFilter.GetFilteredFiles(filesChannel(inputs), globs)))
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

//nolint:misspell // matches backend feature flag name
func TestLegacyBehaviour(t *testing.T) {
	t.Run("flag on returns symlinked file and dir without descending or reporting skips", func(t *testing.T) {
		root := createSymlinkTree(t)
		recorder := newMetricsRecorder(t)
		var logs bytes.Buffer
		logger := zerolog.New(zerolog.SyncWriter(&logs))
		opt := WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_LEGACY_BEHAVIOUR: true}))
		ff := NewFileFilter(root, &logger, opt, WithMetrics(recorder))

		expected := []string{
			filepath.Join(root, "real.js"),
			filepath.Join(root, "real-dir", "file.js"),
			filepath.Join(root, "linked_vuln.js"),
			filepath.Join(root, "inside-link.js"),
			filepath.Join(root, "linked-dir"),
		}
		assert.ElementsMatch(t, expected, drainFilteredFiles(t, ff.GetAllFiles()))

		inputs := append(expected, filepath.Join(root, "linked-dir", "file.js"))
		assert.ElementsMatch(t, inputs, drainFilteredFiles(t, ff.GetFilteredFiles(filesChannel(inputs), []string{"**/.git/**"})))
		requireLoggedAndCounted(t, &logs, recorder)
	})

	t.Run("flag on reads symlinked rule files", func(t *testing.T) {
		root := t.TempDir()
		rules := filepath.Join(t.TempDir(), "rules")
		createFileInPath(t, rules, []byte("*.js\n"))
		createSymlink(t, rules, filepath.Join(root, ".gitignore"))
		createFileInPath(t, filepath.Join(root, "a.js"), []byte("x"))
		createFileInPath(t, filepath.Join(root, "b.go"), []byte("x"))

		ff := NewFileFilter(root, &log.Logger, WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_LEGACY_BEHAVIOUR: true})))
		globs, err := ff.GetRules([]string{".gitignore"})
		require.NoError(t, err)

		got := drainFilteredFiles(t, ff.GetFilteredFiles(ff.GetAllFiles(), globs))
		assert.ElementsMatch(t, []string{filepath.Join(root, ".gitignore"), filepath.Join(root, "b.go")}, got)
	})

	t.Run("flag on fails on unreadable symlinked rule file", func(t *testing.T) {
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
				createSymlink(t, target(t, root), filepath.Join(root, ".gitignore"))

				ff := NewFileFilter(root, &log.Logger, WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_LEGACY_BEHAVIOUR: true})))
				_, err := ff.GetRules([]string{".gitignore"})

				assert.Error(t, err)
			})
		}
	})

	t.Run("flag on still skips excluded folders", func(t *testing.T) {
		root := t.TempDir()
		createFileInPath(t, filepath.Join(root, ".gitignore"), []byte("ignored-dir/\n!ignored-dir/keep.js\n"))
		createFileInPath(t, filepath.Join(root, "ignored-dir", "skip.js"), []byte("x"))
		createFileInPath(t, filepath.Join(root, "ignored-dir", "keep.js"), []byte("x"))
		createFileInPath(t, filepath.Join(root, "kept.js"), []byte("x"))
		createSymlink(t, "kept.js", filepath.Join(root, "linked.js"))

		ff := NewFileFilter(root, &log.Logger, WithConfig(newTestConfig(map[string]bool{
			FF_FILE_FILTER_LEGACY_BEHAVIOUR: true,
			FF_FILE_FILTER_GIT_SEMANTICS:    true,
		})))
		globs, err := ff.GetRules([]string{".gitignore"})
		require.NoError(t, err)

		got := drainFilteredFiles(t, ff.GetFilteredFiles(ff.GetAllFiles(), globs))
		assert.ElementsMatch(t, []string{
			filepath.Join(root, ".gitignore"),
			filepath.Join(root, "kept.js"),
			filepath.Join(root, "linked.js"),
		}, got)
	})

	t.Run("flag off skips symlinks as default", func(t *testing.T) {
		root := createSymlinkTree(t)
		ff := NewFileFilter(root, &log.Logger, WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_LEGACY_BEHAVIOUR: false})))

		assert.ElementsMatch(t, []string{
			filepath.Join(root, "real.js"),
			filepath.Join(root, "real-dir", "file.js"),
		}, drainFilteredFiles(t, ff.GetAllFiles()))
	})
}
