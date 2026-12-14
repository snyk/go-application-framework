package utils

import (
	"bytes"
	"encoding/json"
	"fmt"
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

//nolint:misspell // matches backend feature flag name
func symlinkConfigOpt(legacy, gitSemantics bool) FileFilterOption {
	return WithConfig(newTestConfig(map[string]bool{
		FF_FILE_FILTER_LEGACY_BEHAVIOUR: legacy,
		FF_FILE_FILTER_GIT_SEMANTICS:    gitSemantics,
	}))
}

func unreadableSymlinkTargets() map[string]func(t *testing.T, root string) string {
	return map[string]func(t *testing.T, root string) string{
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
		for _, gitSemantics := range []bool{false, true} {
			t.Run(fmt.Sprintf("git=%v", gitSemantics), func(t *testing.T) {
				root := createSymlinkTree(t)
				recorder := newMetricsRecorder(t)
				var logs bytes.Buffer
				logger := zerolog.New(zerolog.SyncWriter(&logs))
				ff := NewFileFilter(root, &logger, symlinkConfigOpt(true, gitSemantics), WithMetrics(recorder))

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
		}
	})

	t.Run("flag on keeps symlink entries in GetFilteredFiles", func(t *testing.T) {
		for _, gitSemantics := range []bool{false, true} {
			t.Run(fmt.Sprintf("git=%v", gitSemantics), func(t *testing.T) {
				root := createSymlinkTree(t)
				ff := NewFileFilter(root, &log.Logger, symlinkConfigOpt(true, gitSemantics))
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
						got := drainFilteredFiles(t, ff.GetFilteredFiles(filesChannel([]string{input}), globs))
						assert.Equal(t, []string{input}, got)
					})
				}

				assert.ElementsMatch(t, inputs, drainFilteredFiles(t, ff.GetFilteredFiles(filesChannel(inputs), globs)))
			})
		}
	})

	t.Run("flag on reads symlinked rule files", func(t *testing.T) {
		for _, gitSemantics := range []bool{false, true} {
			t.Run(fmt.Sprintf("git=%v", gitSemantics), func(t *testing.T) {
				root := t.TempDir()
				rules := filepath.Join(t.TempDir(), "rules")
				createFileInPath(t, rules, []byte("*.js\n"))
				createSymlink(t, rules, filepath.Join(root, ".gitignore"))
				createFileInPath(t, filepath.Join(root, "a.js"), []byte("x"))
				createFileInPath(t, filepath.Join(root, "b.go"), []byte("x"))

				ff := NewFileFilter(root, &log.Logger, symlinkConfigOpt(true, gitSemantics))
				globs, err := ff.GetRules([]string{".gitignore"})
				require.NoError(t, err)

				got := drainFilteredFiles(t, ff.GetFilteredFiles(ff.GetAllFiles(), globs))
				assert.ElementsMatch(t, []string{filepath.Join(root, ".gitignore"), filepath.Join(root, "b.go")}, got)
			})
		}
	})

	t.Run("flag on fails on unreadable symlinked rule file", func(t *testing.T) {
		for _, gitSemantics := range []bool{false, true} {
			t.Run(fmt.Sprintf("git=%v", gitSemantics), func(t *testing.T) {
				for name, target := range unreadableSymlinkTargets() {
					t.Run(name, func(t *testing.T) {
						root := t.TempDir()
						createSymlink(t, target(t, root), filepath.Join(root, ".gitignore"))

						_, err := NewFileFilter(root, &log.Logger, symlinkConfigOpt(true, gitSemantics)).GetRules([]string{".gitignore"})
						assert.Error(t, err)
					})
				}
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

func TestFileFilter_DotGitSymlink(t *testing.T) {
	setup := func(t *testing.T) (root, realFile, dotGit, dotGitConfig string) {
		t.Helper()
		root = t.TempDir()
		target := filepath.Join(t.TempDir(), "git-target")
		createFileInPath(t, filepath.Join(target, "config"), []byte("x"))
		realFile = filepath.Join(root, "real.js")
		createFileInPath(t, realFile, []byte("x"))
		dotGit = filepath.Join(root, ".git")
		createSymlink(t, target, dotGit)
		return root, realFile, dotGit, filepath.Join(dotGit, "config")
	}

	t.Run("default skips .git symlink and excludes its entries despite negations", func(t *testing.T) {
		for name, option := range gitSemanticsStates() {
			t.Run(name, func(t *testing.T) {
				root, realFile, dotGit, dotGitConfig := setup(t)
				ff := NewFileFilter(root, &log.Logger, option)

				assert.ElementsMatch(t, []string{realFile}, drainFilteredFiles(t, ff.GetAllFiles()))

				inputs := []string{realFile, dotGit, dotGitConfig}
				globs := []string{"**/.git/**", "!**/.git/**"}
				assert.ElementsMatch(t, []string{realFile}, drainFilteredFiles(t, ff.GetFilteredFiles(filesChannel(inputs), globs)))
			})
		}
	})

	t.Run("legacy mode emits .git symlink without descending", func(t *testing.T) {
		for _, gitSemantics := range []bool{false, true} {
			t.Run(fmt.Sprintf("git=%v", gitSemantics), func(t *testing.T) {
				root, realFile, dotGit, dotGitConfig := setup(t)
				ff := NewFileFilter(root, &log.Logger, symlinkConfigOpt(true, gitSemantics))

				assert.ElementsMatch(t, []string{realFile, dotGit}, drainFilteredFiles(t, ff.GetAllFiles()))

				inputs := []string{realFile, dotGit, dotGitConfig}
				defaultGlobs := []string{"**/.git/**"}
				assert.ElementsMatch(t, []string{realFile}, drainFilteredFiles(t, ff.GetFilteredFiles(filesChannel(inputs), defaultGlobs)))

				negatedGlobs := []string{"**/.git/**", "!**/.git/**"}
				if gitSemantics {
					assert.ElementsMatch(t, []string{realFile}, drainFilteredFiles(t, ff.GetFilteredFiles(filesChannel(inputs), negatedGlobs)))
				} else {
					assert.ElementsMatch(t, inputs, drainFilteredFiles(t, ff.GetFilteredFiles(filesChannel(inputs), negatedGlobs)))
				}
			})
		}
	})
}

func TestGetFilteredFiles_NestedUnderSymlinkedRootAndFolder(t *testing.T) {
	t.Run("deeply nested under symlinked folder", func(t *testing.T) {
		root := t.TempDir()
		realNested := filepath.Join(root, "real-dir", "nested", "file.js")
		createFileInPath(t, realNested, []byte("x"))
		createSymlink(t, "real-dir", filepath.Join(root, "linked-dir"))
		linkedNested := filepath.Join(root, "linked-dir", "nested", "file.js")

		for _, legacy := range []bool{false, true} {
			for _, gitSemantics := range []bool{false, true} {
				t.Run(fmt.Sprintf("legacy=%v/git=%v", legacy, gitSemantics), func(t *testing.T) {
					ff := NewFileFilter(root, &log.Logger, symlinkConfigOpt(legacy, gitSemantics))

					inputs := []string{realNested, linkedNested}
					expected := []string{realNested}
					if legacy {
						expected = append(expected, linkedNested)
					}
					got := drainFilteredFiles(t, ff.GetFilteredFiles(filesChannel(inputs), []string{"**/.git/**"}))
					assert.ElementsMatch(t, expected, got)
				})
			}
		}
	})

	t.Run("nested under symlinked root", func(t *testing.T) {
		realRoot := t.TempDir()
		createFileInPath(t, filepath.Join(realRoot, "sub", "file.js"), []byte("x"))
		symlinkRoot := filepath.Join(t.TempDir(), "linked-root")
		createSymlink(t, realRoot, symlinkRoot)
		nested := filepath.Join(symlinkRoot, "sub", "file.js")

		for _, legacy := range []bool{false, true} {
			for _, gitSemantics := range []bool{false, true} {
				t.Run(fmt.Sprintf("legacy=%v/git=%v", legacy, gitSemantics), func(t *testing.T) {
					ff := NewFileFilter(symlinkRoot, &log.Logger, symlinkConfigOpt(legacy, gitSemantics))

					// Symlink filtering applies only below the filter root.
					got := drainFilteredFiles(t, ff.GetFilteredFiles(filesChannel([]string{nested}), []string{"**/.git/**"}))
					assert.Equal(t, []string{nested}, got)
				})
			}
		}
	})
}

func TestGetRules_IgnoresUnreadableSymlinkedRuleFileByDefault(t *testing.T) {
	for name, option := range gitSemanticsStates() {
		t.Run(name, func(t *testing.T) {
			for targetName, target := range unreadableSymlinkTargets() {
				t.Run(targetName, func(t *testing.T) {
					root := t.TempDir()
					createSymlink(t, target(t, root), filepath.Join(root, ".gitignore"))

					globs, err := NewFileFilter(root, &log.Logger, option).GetRules([]string{".gitignore"})
					require.NoError(t, err)
					assert.Equal(t, []string{"**/.git/**"}, globs)
				})
			}
		})
	}
}
