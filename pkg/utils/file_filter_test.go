package utils

import (
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/format/gitignore"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/metrics"
	"github.com/snyk/go-application-framework/internal/testutils/gitworktree"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

// newTestConfig builds an in-memory configuration with the given boolean feature flags preset.
func newTestConfig(flags map[string]bool) configuration.Configuration {
	config := configuration.NewWithOpts()
	for key, value := range flags {
		config.Set(key, value)
	}
	return config
}

// gitSemanticsOn is the file filter option with FF_FILE_FILTER_GIT_SEMANTICS enabled.
func gitSemanticsOn() FileFilterOption {
	return WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_GIT_SEMANTICS: true}))
}

type fileFilterTestCase struct {
	// the name of the test case. Will be used as the test name in t.Run()
	name string
	// path to the repo to be scanned
	repoPath string
	// ruleFiles lists the valid filenames to extract rules from
	ruleFiles []string
	// map of filenames to extract filter rules from. Key is the relative path to the repoPath, value is the content of the file.
	ruleFilesContent map[string]string
	// will assert that these filesToFilter are in the list of filesToFilter to be uploaded. Files paths are relative to the repoPath
	expectedFiles []string
	// filesToFilter lists files in the filesystem that match the expectedGlobs. File paths are relative to the repoPath
	filesToFilter []string
}

func TestFileFilter_GetAllFiles(t *testing.T) {
	t.Run("gets all filesToFilter for path", func(t *testing.T) {
		tempDir := t.TempDir()
		tempFile1 := filepath.Join(tempDir, "test1.ts")
		createFileInPath(t, tempFile1, []byte{})
		tempFile2 := filepath.Join(tempDir, "test2.ts")
		createFileInPath(t, tempFile2, []byte{})

		fileFilter := NewFileFilter(tempDir, &log.Logger)
		actualFiles := fileFilter.GetAllFiles()
		expectedFiles := []string{tempFile1, tempFile2}

		var actualFilesChanLen int
		for actualFile := range actualFiles {
			actualFilesChanLen++
			assert.Contains(t, expectedFiles, actualFile)
		}
		assert.Equal(t, len(expectedFiles), actualFilesChanLen)
	})

	t.Run("handles empty path", func(t *testing.T) {
		fileFilter := NewFileFilter("", &log.Logger)
		actualFiles := fileFilter.GetAllFiles()

		var actualFilesChanLen int
		for range actualFiles {
			actualFilesChanLen++
		}
		assert.Equal(t, 0, actualFilesChanLen)
	})
}

func TestFileFilter_GitSemanticsIsOffByDefault(t *testing.T) {
	t.Run("no config leaves gitSemantics off", func(t *testing.T) {
		fw := NewFileFilter(t.TempDir(), &log.Logger)
		assert.False(t, fw.gitSemantics())
	})

	t.Run("config without the flag leaves gitSemantics off", func(t *testing.T) {
		fw := NewFileFilterFromConfig(t.TempDir(), &log.Logger, newTestConfig(map[string]bool{}))
		assert.False(t, fw.gitSemantics())
	})

	t.Run("config with flag false disables gitSemantics", func(t *testing.T) {
		fw := NewFileFilterFromConfig(
			t.TempDir(),
			&log.Logger,
			newTestConfig(map[string]bool{FF_FILE_FILTER_GIT_SEMANTICS: false}),
		)
		assert.False(t, fw.gitSemantics())
	})

	t.Run("config with flag true enables gitSemantics", func(t *testing.T) {
		fw := NewFileFilterFromConfig(
			t.TempDir(),
			&log.Logger,
			newTestConfig(map[string]bool{FF_FILE_FILTER_GIT_SEMANTICS: true}),
		)
		assert.True(t, fw.gitSemantics())
	})

	t.Run("empty environment variable leaves gitSemantics off", func(t *testing.T) {
		config := configuration.NewWithOpts(configuration.WithAutomaticEnv())
		t.Setenv("INTERNAL_SNYK_FILE_FILTER_GIT_SEMANTICS_ENABLED", "")
		fw := NewFileFilterFromConfig(t.TempDir(), &log.Logger, config)
		assert.False(t, fw.gitSemantics())
	})

	t.Run("environment variable set to true enables gitSemantics", func(t *testing.T) {
		config := configuration.NewWithOpts(configuration.WithAutomaticEnv())
		t.Setenv("INTERNAL_SNYK_FILE_FILTER_GIT_SEMANTICS_ENABLED", "true")
		fw := NewFileFilterFromConfig(t.TempDir(), &log.Logger, config)
		assert.True(t, fw.gitSemantics())
	})
}

// A file re-included by a negation below an excluded folder is kept unless git semantics are on.
func TestFileFilter_ReIncludeBelowExcludedFolderFollowsTheDefault(t *testing.T) {
	cases := []struct {
		name   string
		option FileFilterOption
		want   []string
	}{
		{
			name:   "no config keeps the re-included file",
			option: nil,
			want:   []string{".gitignore", "node_modules/keep.js"},
		},
		{
			name:   "config without the flag keeps the re-included file",
			option: WithConfig(newTestConfig(map[string]bool{})),
			want:   []string{".gitignore", "node_modules/keep.js"},
		},
		{
			name:   "flag true drops the re-included file",
			option: gitSemanticsOn(),
			want:   []string{".gitignore"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			createFileInPath(t, filepath.Join(root, "node_modules", "keep.js"), []byte("x"))
			createFileInPath(t, filepath.Join(root, ".gitignore"), []byte("node_modules/\n!node_modules/keep.js\n"))

			var options []FileFilterOption
			if tc.option != nil {
				options = append(options, tc.option)
			}
			fileFilter := NewFileFilter(root, &log.Logger, options...)

			files := filterFiles(t, fileFilter, []string{".gitignore"})

			expected := make([]string, len(tc.want))
			for i, p := range tc.want {
				expected[i] = filepath.Join(root, filepath.FromSlash(p))
			}
			assert.ElementsMatch(t, expected, files)
		})
	}
}

func TestFileFilter_GetRules_gitignoreFormat(t *testing.T) {
	// create temp filesystem
	tempDir := t.TempDir()
	tempFile1 := filepath.Join(tempDir, "test1.ts")
	createFileInPath(t, tempFile1, []byte{})
	tempFile2 := filepath.Join(tempDir, "test2.ts")
	createFileInPath(t, tempFile2, []byte{})

	t.Run("includes default rules", func(t *testing.T) {
		// create fileFilter
		fileFilter := NewFileFilter(tempDir, &log.Logger, gitSemanticsOn())
		actualRules, err := fileFilter.GetRules([]string{})
		assert.NoError(t, err)

		assert.ElementsMatch(t, fileFilter.defaultRules, actualRules)
	})

	t.Run("gets ignore rules for path", func(t *testing.T) {
		// adds ignore file to filesystem
		ignoreFile := filepath.Join(tempDir, ".gitignore")
		createFileInPath(t, ignoreFile, []byte("test1.ts\n"))

		// create fileFilter
		ruleFiles := []string{".gitignore"}
		fileFilter := NewFileFilter(tempDir, &log.Logger, gitSemanticsOn())
		actualRules, err := fileFilter.GetRules(ruleFiles)
		assert.NoError(t, err)

		// create expected rules
		expectedRules := append(
			[]string{
				fmt.Sprintf("%s/**/test1.ts", filepath.ToSlash(tempDir)),
			},
			fileFilter.defaultRules...,
		)

		assert.ElementsMatch(t, expectedRules, actualRules)
	})

	t.Run("only gets ignore rules from valid files", func(t *testing.T) {
		// adds ignore file to filesystem
		ignoreFile := filepath.Join(tempDir, ".gitignore")
		createFileInPath(t, ignoreFile, []byte("test1.ts\n"))

		// adds a similarly named ignore file to filesystem
		almostAnIgnoreFile := filepath.Join(tempDir, "almost.gitignore.go")
		createFileInPath(t, almostAnIgnoreFile, []byte("package main\n import \"fmt\"\n func main() { fmt.Println(\"hello world\") }"))

		// create fileFilter
		ruleFiles := []string{".gitignore"}
		fileFilter := NewFileFilter(tempDir, &log.Logger, gitSemanticsOn())
		actualRules, err := fileFilter.GetRules(ruleFiles)
		assert.NoError(t, err)

		// create expected rules
		expectedRules := append(
			[]string{
				fmt.Sprintf("%s/**/test1.ts", filepath.ToSlash(tempDir)),
			},
			fileFilter.defaultRules...,
		)

		assert.ElementsMatch(t, expectedRules, actualRules)
	})
}

func TestFileFilter_GetRules_dotSnykFormat(t *testing.T) {
	// create temp filesystem
	tempDir := t.TempDir()
	tempFile1 := "test1.ts"
	tempFilePath1 := filepath.Join(tempDir, tempFile1)
	createFileInPath(t, tempFilePath1, []byte{})
	tempFile2 := "test2.ts"
	tempFilePath2 := filepath.Join(tempDir, tempFile2)
	createFileInPath(t, tempFilePath2, []byte{})

	t.Run("gets ignore rules for .snyk excludes", func(t *testing.T) {
		// adds .snyk ignore file to filesystem
		ignoreFile := filepath.Join(tempDir, ".snyk")
		ignoreFileContent := fmt.Sprintf(`# Snyk (https://snyk.io) policy file
version: v1.25.1
ignore: {}
exclude:
  code:
    - %s
    - %s:
        reason: testing valid expiry
        expires: 3026-01-01T00:00:00Z
        created: 2000-01-01T00:00:00Z
`, tempFile1, tempFile2)
		createFileInPath(t, ignoreFile, []byte(ignoreFileContent))

		// create fileFilter
		ruleFiles := []string{".snyk"}
		fileFilter := NewFileFilter(tempDir, &log.Logger, gitSemanticsOn())
		actualRules, err := fileFilter.GetRules(ruleFiles)
		assert.NoError(t, err)

		// create expected rules
		expectedRules := append(
			[]string{
				fmt.Sprintf("%s/**/%s", filepath.ToSlash(tempDir), tempFile1),
				fmt.Sprintf("%s/**/%s", filepath.ToSlash(tempDir), tempFile2),
			},
			fileFilter.defaultRules...,
		)

		assert.ElementsMatch(t, expectedRules, actualRules)
	})

	t.Run("does not apply ignore rules for expired .snyk excludes", func(t *testing.T) {
		// adds .snyk ignore file to filesystem
		ignoreFile := filepath.Join(tempDir, ".snyk")
		ignoreFileContent := fmt.Sprintf(`# Snyk (https://snyk.io) policy file
version: v1.25.1
ignore: {}
exclude:
  code:
    - %s:
        reason: testing valid expiry
        expires: 3026-01-01T00:00:00Z
        created: 2000-01-01T00:00:00Z
  global:
    - %s:
        reason: testing expired ignore
        expires: Fri, 01 Jan 1999 00:00:00 +0000
        created: Mon, 01 Jan 1990 00:00:00 +0000
`, tempFile1, tempFile2)
		createFileInPath(t, ignoreFile, []byte(ignoreFileContent))

		// create fileFilter
		ruleFiles := []string{".snyk"}
		fileFilter := NewFileFilter(tempDir, &log.Logger, gitSemanticsOn())
		actualRules, err := fileFilter.GetRules(ruleFiles)
		assert.NoError(t, err)

		// create expected rules
		expectedRules := append(
			[]string{
				fmt.Sprintf("%s/**/test1.ts", filepath.ToSlash(tempDir)),
			},
			fileFilter.defaultRules...,
		)

		assert.ElementsMatch(t, expectedRules, actualRules)
	})
}

func TestFileFilter_GetRules_dotSnykSections(t *testing.T) {
	tempDir := t.TempDir()
	codeFile := "code.ts"
	globalFile := "global.ts"
	secretsFile := "secrets.ts"
	// customFile lives under a section this package defines no constant for, to
	// exercise the map-based decode that lets callers opt into arbitrary sections.
	customFile := "custom.ts"
	createFileInPath(t, filepath.Join(tempDir, codeFile), []byte{})
	createFileInPath(t, filepath.Join(tempDir, globalFile), []byte{})
	createFileInPath(t, filepath.Join(tempDir, secretsFile), []byte{})
	createFileInPath(t, filepath.Join(tempDir, customFile), []byte{})

	snykContent := fmt.Sprintf(`exclude:
  code:
    - %s
  global:
    - %s
  secrets:
    - %s
  newsection:
    - %s
`, codeFile, globalFile, secretsFile, customFile)

	// globsFor returns the expected glob patterns for a given filename.
	globsFor := func(file string) []string {
		return []string{
			fmt.Sprintf("%s/**/%s", filepath.ToSlash(tempDir), file),
		}
	}

	tests := []struct {
		name          string
		options       []FileFilterOption
		expectedFiles []string
	}{
		{
			name:          "defaults to code and global sections",
			options:       nil,
			expectedFiles: []string{codeFile, globalFile},
		},
		{
			name:          "applies only the requested section",
			options:       []FileFilterOption{WithDotSnykSections([]DotSnykExcludeSectionName{DotSnykExcludeSecrets})},
			expectedFiles: []string{secretsFile},
		},
		{
			name:          "applies all sections when requested",
			options:       []FileFilterOption{WithDotSnykSections([]DotSnykExcludeSectionName{DotSnykExcludeCode, DotSnykExcludeGlobal, DotSnykExcludeSecrets})},
			expectedFiles: []string{codeFile, globalFile, secretsFile},
		},
		{
			name:          "empty slice disables all .snyk exclusions",
			options:       []FileFilterOption{WithDotSnykSections([]DotSnykExcludeSectionName{})},
			expectedFiles: []string{},
		},
		{
			// no code change in file_filter.go is needed to support a new section
			name:          "supports sections without a predefined constant",
			options:       []FileFilterOption{WithDotSnykSections([]DotSnykExcludeSectionName{"newsection"})},
			expectedFiles: []string{customFile},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ignoreFile := filepath.Join(tempDir, ".snyk")
			createFileInPath(t, ignoreFile, []byte(snykContent))

			fileFilter := NewFileFilter(tempDir, &log.Logger, append([]FileFilterOption{gitSemanticsOn()}, test.options...)...)
			actualRules, err := fileFilter.GetRules([]string{".snyk"})
			assert.NoError(t, err)

			var expectedRules []string
			for _, file := range test.expectedFiles {
				expectedRules = append(expectedRules, globsFor(file)...)
			}
			expectedRules = append(expectedRules, fileFilter.defaultRules...)

			assert.ElementsMatch(t, expectedRules, actualRules)
		})
	}

	t.Run("preserves code-before-global ordering by default", func(t *testing.T) {
		ignoreFile := filepath.Join(tempDir, ".snyk")
		createFileInPath(t, ignoreFile, []byte(snykContent))

		fileFilter := NewFileFilter(tempDir, &log.Logger, gitSemanticsOn())
		actualRules, err := fileFilter.GetRules([]string{".snyk"})
		assert.NoError(t, err)

		// strip default rules to compare only the .snyk-derived globs
		snykRules := actualRules[len(fileFilter.defaultRules):]
		expectedRules := append(globsFor(codeFile), globsFor(globalFile)...)
		assert.Equal(t, expectedRules, snykRules)
	})
}

// TestFileFilter_GetRules_dotSnykMalformedSection verifies that .snyk exclude
// sections are decoded independently: a section whose value is not a sequence
// (e.g. a stray scalar) is malformed and must be skipped without dropping the
// valid exclusions from other sections, and a malformed section a caller never
// opts into must be ignored entirely. In every case the valid code exclusion
// must survive.
func TestFileFilter_GetRules_dotSnykMalformedSection(t *testing.T) {
	tempDir := t.TempDir()
	codeFile := "code.ts"
	createFileInPath(t, filepath.Join(tempDir, codeFile), []byte{})

	// The code section is valid; global and secrets are malformed (scalars where a
	// sequence is expected).
	snykContent := fmt.Sprintf(`exclude:
  code:
    - %s
  global: not-a-list
  secrets: not-a-list
`, codeFile)
	createFileInPath(t, filepath.Join(tempDir, ".snyk"), []byte(snykContent))

	// globsFor returns the expected glob patterns for a given filename.
	globsFor := func(file string) []string {
		return []string{
			fmt.Sprintf("%s/**/%s", filepath.ToSlash(tempDir), file),
		}
	}

	tests := []struct {
		name    string
		options []FileFilterOption
	}{
		{
			// code and global are both requested (the default); the malformed global
			// is skipped while the valid code exclusion still applies.
			name:    "malformed requested section is skipped, other requested sections still apply",
			options: nil,
		},
		{
			// only code is requested; the malformed secrets section is not parsed.
			name:    "malformed non-requested section is ignored",
			options: []FileFilterOption{WithDotSnykSections([]DotSnykExcludeSectionName{DotSnykExcludeCode})},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fileFilter := NewFileFilter(tempDir, &log.Logger, append([]FileFilterOption{gitSemanticsOn()}, test.options...)...)
			actualRules, err := fileFilter.GetRules([]string{".snyk"})
			assert.NoError(t, err)

			expectedRules := append(globsFor(codeFile), fileFilter.defaultRules...)
			assert.ElementsMatch(t, expectedRules, actualRules,
				"a malformed section must not drop valid exclusions from other sections")
		})
	}
}

func TestFileFilter_GetFilteredFiles(t *testing.T) {
	cases := testCases(t)
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			setupTestFileSystem(t, testCase)

			fileFilter := NewFileFilter(testCase.repoPath, &log.Logger)

			files := fileFilter.GetAllFiles()

			globs, err := fileFilter.GetRules(testCase.ruleFiles)
			assert.NoError(t, err)

			filteredFiles := fileFilter.GetFilteredFiles(files, globs)
			expectedFilePaths := make([]string, 0)
			for _, file := range testCase.expectedFiles {
				expectedFilePaths = append(expectedFilePaths, filepath.Join(testCase.repoPath, file))
			}

			for filteredFile := range filteredFiles {
				assert.Contains(t, expectedFilePaths, filteredFile)
			}

			t.Run("2nd call should return the same filesToFilter", func(t *testing.T) {
				filteredFiles := fileFilter.GetFilteredFiles(files, globs)
				for filteredFile := range filteredFiles {
					assert.Contains(t, expectedFilePaths, filteredFile)
				}
			})
		})
	}
}

// TestFileFilter_GetFilteredFiles_pathWithRegexMetaChars checks that ignore rules still
// apply when the project path contains regex metacharacters (CLI-1648).
func TestFileFilter_GetFilteredFiles_pathWithRegexMetaChars(t *testing.T) {
	metaCharDirs := []string{
		"OneDrive - Foobar (Team1)", // parentheses + spaces (customer's path shape)
		"Program Files (x86)",       // parentheses + spaces
		"a+b",                       // plus
		"c{d}",                      // braces (not a valid quantifier)
		"backup{2}",                 // braces forming a valid regex quantifier
		"a^b",                       // caret
		"a|b",                       // pipe / alternation
		"a$b",                       // dollar
		"a*b",                       // glob wildcard in the path
		"a[b]c",                     // glob character class in the path
		"a?b",                       // glob single-char wildcard in the path
		"a\\b",                      // literal backslash (legal on unix, illegal on windows)
		"first.last",                // dot in path (e.g. C:\Users\first.last)
		"Users/first.last/OneDrive - Foobar (Team1)/docs", // combined: dot + parens + spaces
	}

	// Characters Windows does not allow in file/directory names, so such paths cannot exist
	// there and the corresponding cases are skipped on Windows.
	const windowsIllegalChars = `<>:"/\|?*`

	for _, dirName := range metaCharDirs {
		t.Run(dirName, func(t *testing.T) {
			if runtime.GOOS == "windows" && strings.ContainsAny(dirName, windowsIllegalChars) {
				t.Skipf("%q contains characters not allowed in Windows paths", dirName)
			}
			base := filepath.Join(t.TempDir(), dirName, "repo")
			nodeModulesFile := filepath.Join(base, "node_modules", "lib", "index.js")
			appFile := filepath.Join(base, "app.js")
			gitignore := filepath.Join(base, ".gitignore")
			createFileInPath(t, nodeModulesFile, []byte("x"))
			createFileInPath(t, appFile, []byte("x"))
			createFileInPath(t, gitignore, []byte("node_modules\n"))

			config := newTestConfig(map[string]bool{FF_FILE_FILTER_METACHARACTER_FIX: true})
			fileFilter := NewFileFilter(base, &log.Logger, WithConfig(config))
			globs, err := fileFilter.GetRules([]string{".gitignore"})
			assert.NoError(t, err)

			var filtered []string
			for f := range fileFilter.GetFilteredFiles(fileFilter.GetAllFiles(), globs) {
				filtered = append(filtered, f)
			}

			assert.Contains(t, filtered, appFile, "app.js should be scanned")
			assert.NotContains(t, filtered, nodeModulesFile, "node_modules must be excluded")
		})
	}
}

type ignoreRuleScenario struct {
	name string
	// scanRootName, when set, roots the FileFilter at t.TempDir()/scanRootName instead of
	// t.TempDir(). This exercises metacharacters in the scan root itself, not just in
	// intermediate directories. files/excluded/kept remain relative to that root.
	scanRootName string
	// files maps a slash-separated path (relative to the scan root) to its content.
	files map[string]string
	// ruleFiles lists the valid ignore filenames to extract rules from.
	ruleFiles []string
	// excluded/kept list slash-separated paths that must / must not be filtered out.
	excluded []string
	kept     []string
	// windowsOnly skips the scenario on non-Windows platforms.
	windowsOnly bool
	// skipOnWindows skips the scenario on Windows, for paths that contain characters Windows
	// does not allow in file/directory names (e.g. "|", "\\").
	skipOnWindows bool
}

// TestFileFilter_GetFilteredFiles_ignoreRuleScenarios is the behavioral regression net for the
// special-character-path fix (CLI-1648). Each scenario builds a filesystem (including ignore
// files), filters it, then asserts which files survive.
//
// This is deliberately NOT a full gitignore conformance suite: go-gitignore has known gaps we
// cannot fix here (the "?" single-char wildcard, escaped trailing spaces, full POSIX character
// classes). We only cover behavior the library supports and that the fix must preserve.
func TestFileFilter_GetFilteredFiles_ignoreRuleScenarios(t *testing.T) {
	scenarios := []ignoreRuleScenario{
		// --- Existing behaviors (kept) ---
		{
			name: "negated character class rule keeps working",
			files: map[string]string{
				".gitignore":      "cache[^S]\n",
				"cache1/index.js": "x", // matches cache[^S]
				"cacheS/index.js": "x", // excluded from the negated class
				"app.js":          "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"cache1/index.js"},
			kept:      []string{"cacheS/index.js", "app.js"},
		},
		{
			name: "ignore file in dir with regex metacharacters",
			files: map[string]string{
				"my (dir)/.gitignore": "secret.txt\n",
				"my (dir)/secret.txt": "x",
				"my (dir)/keep.txt":   "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"my (dir)/secret.txt"},
			kept:      []string{"my (dir)/keep.txt"},
		},
		{
			name: "deeply nested ignore file with metacharacters at every level",
			files: map[string]string{
				"a (1)/b [2]/c +3/.gitignore": "secret.txt\n",
				"a (1)/b [2]/c +3/secret.txt": "x",
				"a (1)/b [2]/c +3/keep.txt":   "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"a (1)/b [2]/c +3/secret.txt"},
			kept:      []string{"a (1)/b [2]/c +3/keep.txt"},
		},
		{
			name: "nested rule is scoped to its own directory",
			files: map[string]string{
				"sub (x)/.gitignore": "only.txt\n",
				"sub (x)/only.txt":   "x",
				"other/only.txt":     "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"sub (x)/only.txt"},
			kept:      []string{"other/only.txt"},
		},
		{
			name: "directory rule excludes all contents at any depth",
			files: map[string]string{
				".gitignore":           "build/\n",
				"build/out.js":         "x",
				"build/nested/deep.js": "x",
				"src/app.js":           "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"build/out.js", "build/nested/deep.js"},
			kept:      []string{"src/app.js"},
		},

		// --- A. Special-character scan roots (customer bug family) ---
		{
			name:         "scan root with parentheses and spaces",
			scanRootName: "OneDrive - Foobar (Team1)",
			files: map[string]string{
				".gitignore":                "node_modules\n",
				"node_modules/lib/index.js": "x",
				"app.js":                    "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"node_modules/lib/index.js"},
			kept:      []string{"app.js"},
		},
		{
			name:         "scan root with dot",
			scanRootName: "first.last",
			files: map[string]string{
				".gitignore":                "node_modules\n",
				"node_modules/lib/index.js": "x",
				"app.js":                    "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"node_modules/lib/index.js"},
			kept:      []string{"app.js"},
		},
		{
			name:         "scan root combined customer shape",
			scanRootName: "first.last/OneDrive - Foobar (Team1)",
			files: map[string]string{
				".gitignore":                "node_modules\n",
				"node_modules/lib/index.js": "x",
				"app.js":                    "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"node_modules/lib/index.js"},
			kept:      []string{"app.js"},
		},
		{
			name:         "scan root with plus and braces",
			scanRootName: "a+b/c{d}",
			files: map[string]string{
				".gitignore":                "node_modules\n",
				"node_modules/lib/index.js": "x",
				"app.js":                    "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"node_modules/lib/index.js"},
			kept:      []string{"app.js"},
		},
		{
			name:          "scan root with caret dollar and pipe",
			scanRootName:  "a^b/a$b/a|b", // "|" is illegal on Windows
			skipOnWindows: true,
			files: map[string]string{
				".gitignore":                "node_modules\n",
				"node_modules/lib/index.js": "x",
				"app.js":                    "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"node_modules/lib/index.js"},
			kept:      []string{"app.js"},
		},
		{
			name:          "scan root with backslash", // "\" is illegal on Windows
			scanRootName:  "a\\b",
			skipOnWindows: true,
			files: map[string]string{
				".gitignore":                "node_modules\n",
				"node_modules/lib/index.js": "x",
				"app.js":                    "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"node_modules/lib/index.js"},
			kept:      []string{"app.js"},
		},

		// --- B. gitignore rule variations (library-supported only) ---
		{
			name: "glob star matches extension",
			files: map[string]string{
				".gitignore": "*.log\n",
				"a.log":      "x",
				"a.txt":      "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"a.log"},
			kept:      []string{"a.txt"},
		},
		{
			name: "leading slash anchors to root",
			files: map[string]string{
				".gitignore":        "/root-only.txt\n",
				"root-only.txt":     "x",
				"sub/root-only.txt": "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"root-only.txt"},
			kept:      []string{"sub/root-only.txt"},
		},
		{
			name: "trailing slash excludes directory contents",
			files: map[string]string{
				".gitignore":   "logs/\n",
				"logs/a.txt":   "x",
				"logs/b/c.txt": "x",
				"logsx.txt":    "x", // sibling whose name only shares the stem is kept
				"src/app.js":   "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"logs/a.txt", "logs/b/c.txt"},
			kept:      []string{"logsx.txt", "src/app.js"},
		},
		{
			name: "nested path rule scoped to that path",
			files: map[string]string{
				".gitignore":     "src/gen/\n",
				"src/gen/g.js":   "x",
				"other/gen/g.js": "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"src/gen/g.js"},
			kept:      []string{"other/gen/g.js"},
		},
		{
			name: "double star matches at multiple depths",
			files: map[string]string{
				".gitignore":        "**/dist\n",
				"dist/a.js":         "x",
				"pkg/dist/b.js":     "x",
				"pkg/sub/dist/c.js": "x",
				"src/app.js":        "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"dist/a.js", "pkg/dist/b.js", "pkg/sub/dist/c.js"},
			kept:      []string{"src/app.js"},
		},
		{
			name: "negation re-includes a file",
			files: map[string]string{
				".gitignore": "*.log\n!keep.log\n",
				"a.log":      "x",
				"keep.log":   "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"a.log"},
			kept:      []string{"keep.log"},
		},
		{
			name: "comments and blank lines are ignored",
			files: map[string]string{
				".gitignore":                "# a comment\n\nnode_modules\n\n# trailing comment\n",
				"node_modules/lib/index.js": "x",
				"app.js":                    "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"node_modules/lib/index.js"},
			kept:      []string{"app.js"},
		},

		// --- C. Ignore-file-format variations ---
		{
			name: "dcignore file is honored",
			files: map[string]string{
				".dcignore":                 "node_modules\n",
				"node_modules/lib/index.js": "x",
				"app.js":                    "x",
			},
			ruleFiles: []string{".dcignore"},
			excluded:  []string{"node_modules/lib/index.js"},
			kept:      []string{"app.js"},
		},
		{
			name: "snyk global exclude (customer file)",
			files: map[string]string{
				".snyk":                     "# Snyk (https://snyk.io) policy file\nversion: v1.25.1\nexclude:\n  global:\n    - node_modules\n",
				"node_modules/lib/index.js": "x",
				"app.js":                    "x",
			},
			ruleFiles: []string{".snyk"},
			excluded:  []string{"node_modules/lib/index.js"},
			kept:      []string{"app.js"},
		},
		{
			name: "snyk code exclude",
			files: map[string]string{
				".snyk":       "version: v1.25.1\nexclude:\n  code:\n    - dist\n",
				"dist/out.js": "x",
				"app.js":      "x",
			},
			ruleFiles: []string{".snyk"},
			excluded:  []string{"dist/out.js"},
			kept:      []string{"app.js"},
		},
		{
			name: "gitignore and snyk applied together",
			files: map[string]string{
				".gitignore":                "node_modules\n",
				".snyk":                     "version: v1.25.1\nexclude:\n  global:\n    - dist\n",
				"node_modules/lib/index.js": "x",
				"dist/out.js":               "x",
				"app.js":                    "x",
			},
			ruleFiles: []string{".gitignore", ".snyk"},
			excluded:  []string{"node_modules/lib/index.js", "dist/out.js"},
			kept:      []string{"app.js"},
		},
		{
			name: "nested gitignore files scope independently",
			files: map[string]string{
				".gitignore":     "root.txt\n",
				"root.txt":       "x",
				"pkg/.gitignore": "pkg.txt\n",
				"pkg/pkg.txt":    "x",
				"pkg/root.txt":   "x", // root rule also applies here (matches at any level)
				"pkg/keep.txt":   "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"root.txt", "pkg/pkg.txt", "pkg/root.txt"},
			kept:      []string{"pkg/keep.txt"},
		},

		// --- C2. Special characters in the ignore rule pattern itself ---
		// git treats parentheses/spaces in a gitignore pattern as literal (fnmatch), so a folder
		// literally named "build (old)" should be excluded. These currently fail because the
		// rule side only escapes "$"; regex metacharacters in the rule reach go-gitignore and are
		// interpreted as regex. Documents the gap mirror of the base-path fix (CLI-1648).
		{
			name: "gitignore rule with parentheses and spaces",
			files: map[string]string{
				".gitignore":         "build (old)/\n",
				"build (old)/out.js": "x",
				"build/keep.js":      "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"build (old)/out.js"},
			kept:      []string{"build/keep.js"},
		},
		{
			name: "snyk rule with parentheses and spaces",
			files: map[string]string{
				".snyk":              "version: v1.25.1\nexclude:\n  global:\n    - build (old)\n",
				"build (old)/out.js": "x",
				"build/keep.js":      "x",
			},
			ruleFiles: []string{".snyk"},
			excluded:  []string{"build (old)/out.js"},
			kept:      []string{"build/keep.js"},
		},
		{
			// Guards every character in ruleRegexMetaChars except "|" (Windows-illegal, covered
			// below). Each metachar sits where leaving it unescaped would change the regex, so
			// dropping any one from the map makes go-gitignore mismatch the literal folder and
			// this case fails: "$" (anchor), "(c)" (group), "d+" (quantifier), "e{2}" (repetition).
			name: "gitignore rule with all windows-legal regex metacharacters",
			files: map[string]string{
				".gitignore":           "a$b(c)d+e{2}f/\n",
				"a$b(c)d+e{2}f/out.js": "x",
				"keep.js":              "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"a$b(c)d+e{2}f/out.js"},
			kept:      []string{"keep.js"},
		},
		{
			// "|" (alternation) is the only ruleRegexMetaChars entry illegal in Windows paths.
			name:          "gitignore rule with pipe metacharacter",
			skipOnWindows: true,
			files: map[string]string{
				".gitignore": "a|b/\n",
				"a|b/out.js": "x",
				"keep.js":    "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"a|b/out.js"},
			kept:      []string{"keep.js"},
		},

		// --- D. Path structure / real-world combinations ---
		{
			name: "deeply nested exclusion",
			files: map[string]string{
				".gitignore":          "build/\n",
				"build/a/b/c/deep.js": "x",
				"src/a/b/c/keep.js":   "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"build/a/b/c/deep.js"},
			kept:      []string{"src/a/b/c/keep.js"},
		},
		{
			name: "multiple siblings only matched one excluded",
			files: map[string]string{
				".gitignore": "temp\n",
				"temp/a.js":  "x",
				"tempx/a.js": "x",
				"atemp/a.js": "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"temp/a.js"},
			kept:      []string{"tempx/a.js", "atemp/a.js"},
		},
		{
			name: "monorepo node_modules at multiple levels",
			files: map[string]string{
				".gitignore":                             "node_modules\n",
				"node_modules/root/index.js":             "x",
				"packages/app/.gitignore":                "dist\n",
				"packages/app/node_modules/pkg/index.js": "x",
				"packages/app/dist/out.js":               "x",
				"packages/app/src/main.js":               "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded: []string{
				"node_modules/root/index.js",
				"packages/app/node_modules/pkg/index.js",
				"packages/app/dist/out.js",
			},
			kept: []string{"packages/app/src/main.js"},
		},

		// --- E. OS-specific: drive-letter scan root (Windows-only) ---
		{
			name:         "windows drive-letter scan root",
			windowsOnly:  true,
			scanRootName: "project",
			files: map[string]string{
				".gitignore":                "node_modules\n",
				"node_modules/lib/index.js": "x",
				"app.js":                    "x",
			},
			ruleFiles: []string{".gitignore"},
			excluded:  []string{"node_modules/lib/index.js"},
			kept:      []string{"app.js"},
		},
	}

	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			if tc.windowsOnly && runtime.GOOS != "windows" {
				t.Skip("scenario only applies on Windows")
			}
			if tc.skipOnWindows && runtime.GOOS == "windows" {
				t.Skip("path contains characters not allowed on Windows")
			}

			root := t.TempDir()
			if tc.scanRootName != "" {
				root = filepath.Join(root, filepath.FromSlash(tc.scanRootName))
			}
			for p, content := range tc.files {
				createFileInPath(t, filepath.Join(root, filepath.FromSlash(p)), []byte(content))
			}

			config := newTestConfig(map[string]bool{FF_FILE_FILTER_METACHARACTER_FIX: true})
			fileFilter := NewFileFilter(root, &log.Logger, WithConfig(config))
			globs, err := fileFilter.GetRules(tc.ruleFiles)
			assert.NoError(t, err)

			kept := make(map[string]bool)
			for f := range fileFilter.GetFilteredFiles(fileFilter.GetAllFiles(), globs) {
				rel, relErr := filepath.Rel(root, f)
				assert.NoError(t, relErr)
				kept[filepath.ToSlash(rel)] = true
			}

			for _, e := range tc.excluded {
				assert.False(t, kept[e], "%q must be excluded", e)
			}
			for _, k := range tc.kept {
				assert.True(t, kept[k], "%q must be kept", k)
			}
		})
	}
}

// TestFileFilter_GetFilteredFiles_uncPaths covers UNC-style scan roots on Windows using real
// filesystem walks. t.TempDir() is a local path, so these derive a UNC-style root that points
// at the same files. They are Windows-only and skip gracefully when the derived root is not
// reachable (e.g. admin shares disabled). Unit-level UNC glob building is covered separately in
// TestParseIgnoreRuleToGlobs.
func TestFileFilter_GetFilteredFiles_uncPaths(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("UNC paths only exist on Windows")
	}

	// buildTree creates the standard node_modules/app.js/.gitignore tree under base and returns
	// the FileFilter rooted at scanRoot (which may be a UNC-style alias of base).
	assertFiltered := func(t *testing.T, scanRoot string, options ...FileFilterOption) {
		t.Helper()
		fileFilter := NewFileFilter(scanRoot, &log.Logger, options...)
		globs, err := fileFilter.GetRules([]string{".gitignore"})
		assert.NoError(t, err)

		kept := make(map[string]bool)
		for f := range fileFilter.GetFilteredFiles(fileFilter.GetAllFiles(), globs) {
			rel, relErr := filepath.Rel(scanRoot, f)
			assert.NoError(t, relErr)
			kept[filepath.ToSlash(rel)] = true
		}
		assert.False(t, kept["node_modules/lib/index.js"], "node_modules must be excluded")
		assert.True(t, kept["app.js"], "app.js must be kept")
	}

	makeTree := func(t *testing.T, base string) {
		t.Helper()
		createFileInPath(t, filepath.Join(base, ".gitignore"), []byte("node_modules\n"))
		createFileInPath(t, filepath.Join(base, "node_modules", "lib", "index.js"), []byte("x"))
		createFileInPath(t, filepath.Join(base, "app.js"), []byte("x"))
	}

	// driveToAdminShare converts "C:\path" to "\\localhost\C$\path" (and 127.0.0.1 variant).
	driveToAdminShare := func(host, p string) (string, bool) {
		if len(p) < 2 || p[1] != ':' {
			return "", false
		}
		drive := string(p[0])
		rest := strings.TrimPrefix(p[2:], `\`)
		return `\\` + host + `\` + drive + `$\` + rest, true
	}

	t.Run("genuine UNC via admin share", func(t *testing.T) {
		base := t.TempDir()
		makeTree(t, base)
		for _, host := range []string{"localhost", "127.0.0.1"} {
			unc, ok := driveToAdminShare(host, base)
			if !ok {
				t.Skipf("temp dir %q is not a drive-letter path", base)
			}
			if _, err := os.Stat(unc); err != nil {
				continue // admin share not reachable on this host, try the next
			}
			assertFiltered(t, unc)
			return
		}
		t.Skip("admin share (C$) not accessible; cannot exercise genuine UNC")
	})

	t.Run("extended-length prefix", func(t *testing.T) {
		base := t.TempDir()
		makeTree(t, base)
		extended := `\\?\` + base
		if _, err := os.Stat(extended); err != nil {
			t.Skipf("extended-length path not accessible: %v", err)
		}
		assertFiltered(t, extended)
	})

	t.Run("UNC with metacharacters via admin share", func(t *testing.T) {
		base := filepath.Join(t.TempDir(), "OneDrive - Foobar (Team1)")
		makeTree(t, base)
		unc, ok := driveToAdminShare("localhost", base)
		if !ok {
			t.Skipf("temp dir %q is not a drive-letter path", base)
		}
		if _, err := os.Stat(unc); err != nil {
			t.Skip("admin share (C$) not accessible; cannot exercise genuine UNC")
		}
		config := newTestConfig(map[string]bool{FF_FILE_FILTER_METACHARACTER_FIX: true})
		assertFiltered(t, unc, WithConfig(config))
	})
}

func BenchmarkFileFilter_GetFilteredFiles(b *testing.B) {
	b.Log("Creating filesystem...")
	rootDir := b.TempDir()
	filesPerFolder := 100
	folderDepth := 100
	err := generateFilesAndFolders(rootDir, filesPerFolder, folderDepth)
	assert.NoError(b, err)
	b.Log("Created file system")

	b.Log("Creating ignore file...")
	// create ignore file in root dir ignoring any file with name 'test1.ts'
	ignoreFile := filepath.Join(rootDir, ".gitignore")
	ruleFiles := []string{".gitignore"}

	gitIgnoreContent := ""
	for i := 1; i < folderDepth; i++ {
		gitIgnoreContent += fmt.Sprintf("folder_%d\n", i)
	}

	createFileInPath(b, ignoreFile, []byte(gitIgnoreContent))
	b.Log("Created ignore file")

	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		fileFilter := NewFileFilter(rootDir, &log.Logger, WithThreadNumber(runtime.NumCPU()))

		b.StartTimer()
		globs, err := fileFilter.GetRules(ruleFiles)
		assert.NoError(b, err)
		filteredFiles := fileFilter.GetFilteredFiles(fileFilter.GetAllFiles(), globs)
		b.StopTimer()

		var actualFilteredFilesLen int
		for range filteredFiles {
			actualFilteredFilesLen++
		}

		assert.Equal(b, filesPerFolder+1, actualFilteredFilesLen) // +1 is the gitignore file
	}
}

func generateFilesAndFolders(rootDir string, filesPerFolder int, folderDepth int) error {
	for i := 0; i < folderDepth; i++ {
		currDir := filepath.Join(rootDir, fmt.Sprintf("folder_%d", i+1))
		if err := os.MkdirAll(currDir, 0755); err != nil {
			return err
		}

		for j := 0; j < filesPerFolder; j++ {
			filePath := filepath.Join(currDir, fmt.Sprintf("file_%d.txt", j+1))
			file, err := os.Create(filePath)
			if err != nil {
				return err
			}

			err = file.Close()
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func testCases(t *testing.T) []fileFilterTestCase {
	t.Helper()

	cases := []fileFilterTestCase{
		{
			name:      "filters by default rules when no matching rules are found",
			repoPath:  t.TempDir(),
			ruleFiles: []string{".gitignore"},
			ruleFilesContent: map[string]string{
				".gitignore": "some_random_thing_that_is_not_in_the_filesystem.json",
			},
			filesToFilter: []string{},
			expectedFiles: []string{"file1.java", "file2.java", ".gitignore"},
		},
		{
			name:             "filters by default rules when folder is empty",
			repoPath:         t.TempDir(),
			ruleFiles:        []string{},
			ruleFilesContent: map[string]string{},
			filesToFilter:    []string{},
			expectedFiles:    []string{},
		},
		{
			name:      "Respects ignore rules",
			repoPath:  t.TempDir(),
			ruleFiles: []string{".gitignore"},
			ruleFilesContent: map[string]string{
				".gitignore": "*.java\n",
			},
			filesToFilter: []string{"file1.java", "file2.java", "path/to/file3.java"},
			expectedFiles: []string{"file1.js", "path/to/file2.js", ".gitignore"},
		},
		{
			name:      "Respects default ignore rules",
			repoPath:  t.TempDir(),
			ruleFiles: []string{".gitignore"},
			ruleFilesContent: map[string]string{
				".gitignore": "",
			},
			filesToFilter: []string{},
			expectedFiles: []string{"file1.java", ".gitignore"},
		},
		{
			name:      "Respects negation rules",
			repoPath:  t.TempDir(),
			ruleFiles: []string{".gitignore"},
			ruleFilesContent: map[string]string{
				".gitignore": ("*.java\n") + ("!file1.java\n") + ("!path/to/file3.java\n"),
			},
			filesToFilter: []string{"file2.java"},
			expectedFiles: []string{"file1.java", "path/to/file3.java", ".gitignore"},
		},
		{
			name:      "Respects negation rules for filesToFilter inside folders",
			repoPath:  t.TempDir(),
			ruleFiles: []string{".gitignore"},
			ruleFilesContent: map[string]string{
				".gitignore": ("/path/*\n") + ("!/path/file2.java\n"),
			},
			filesToFilter: []string{"path/file3.java", "path/to/file5.java"},
			expectedFiles: []string{"file1.java", "path/file2.java", ".gitignore"},
		},
		{
			name:      "Nested ignore rules",
			repoPath:  t.TempDir(),
			ruleFiles: []string{".gitignore"},
			ruleFilesContent: map[string]string{
				".gitignore":         "*.java\n",
				"path/to/.gitignore": "*.js\n",
			},
			filesToFilter: []string{"file1.java", "path/to/file1.js", "path/to/nested/file2.js"},
			expectedFiles: []string{"file1.js", "file1.txt", "path/to/file2.txt", ".gitignore", "path/to/.gitignore"},
		},
		{
			name:      "Ignored folder with negation rules",
			repoPath:  t.TempDir(),
			ruleFiles: []string{".gitignore"},
			ruleFilesContent: map[string]string{
				".gitignore":   "/a/",
				"a/.gitignore": "!*.txt",
			},
			filesToFilter: []string{"a/file2.js"},
			expectedFiles: []string{"file1.js", "a/file1.txt", ".gitignore", "a/.gitignore"},
		},
		{
			name:      "Supports .dcignore rule file",
			repoPath:  t.TempDir(),
			ruleFiles: []string{".dcignore"},
			ruleFilesContent: map[string]string{
				".dcignore":   "/a/",
				"a/.dcignore": "!*.txt",
			},
			filesToFilter: []string{"a/file2.js"},
			expectedFiles: []string{"file1.js", "a/file1.txt", ".dcignore", "a/.dcignore"},
		},
		{
			name:      "Supports .snyk style exclude rules",
			repoPath:  t.TempDir(),
			ruleFiles: []string{".snyk"},
			ruleFilesContent: map[string]string{
				".snyk": `
exclude:
  code:
    - path/to/code/ignore1
    - path/to/code/ignore2:
        reason: testing map format
        expires: 3026-01-01T00:00:00Z
  global:
    - path/to/global/ignore1
    - path/to/global/ignore2:
        reason: testing expired rule
        expires: 1999-01-01T00:00:00Z
`,
			},
			filesToFilter: []string{
				"path/to/code/ignore1/ignoredFile.java",
				"path/to/code/ignore2/ignoredFile.java",
				"path/to/global/ignore1/ignoredFile.java",
				"path/to/global/ignore2/ignoredFile.java", // expired, should NOT be filtered
			},
			expectedFiles: []string{"path/to/code/notIgnored.java", "path/to/global/ignore2/ignoredFile.java", ".snyk"},
		},
	}
	return cases
}

func setupTestFileSystem(t *testing.T, testCase fileFilterTestCase) {
	t.Helper()

	// create rule files
	for ignoreFilePath, ignoreFileContent := range testCase.ruleFilesContent {
		ignoreFileAbsPath := filepath.Join(testCase.repoPath, ignoreFilePath)
		createFileInPath(t, ignoreFileAbsPath, []byte(ignoreFileContent))
	}

	// create filesystem
	allFiles := append(testCase.expectedFiles, testCase.filesToFilter...)
	for _, file := range allFiles {
		// skip any rule files as they've already been created above
		for _, ruleFile := range testCase.ruleFiles {
			if strings.Contains(file, ruleFile) {
				filePath := filepath.Join(testCase.repoPath, file)
				createFileInPath(t, filePath, []byte{})
			}
		}
	}
}

func createFileInPath(tb testing.TB, filePath string, content []byte) {
	tb.Helper()
	baseDir := filepath.Dir(filePath)
	err := os.MkdirAll(baseDir, 0755)
	assert.NoError(tb, err)
	err = os.WriteFile(filePath, content, 0777)
	assert.NoError(tb, err)
}

func TestParseIgnoreRuleToGlobs(t *testing.T) {
	testCases := []struct {
		name           string
		rule           string
		baseDir        string
		invalidRules   []string
		expectedGlobs  []string
		skipNonWindows bool
	}{
		{
			name:          "invalid rules are ignored",
			rule:          ".",
			baseDir:       "/tmp/test",
			invalidRules:  []string{"."},
			expectedGlobs: []string{},
		},
		{
			name:          "handles special characters",
			rule:          "*$",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/**/*\\$"},
		},
		{
			name:          "single slash has no effect",
			rule:          "/",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{},
		},
		{
			name:          "negated single slash has no effect",
			rule:          "!/",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{},
		},
		{
			name:          "slash with star ignores everything",
			rule:          "/*",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/*"},
		},
		{
			name:          "root directory pattern",
			rule:          "/foo",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/foo"},
		},
		{
			name:          "root directory with trailing slash",
			rule:          "/foo/",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/foo/"},
		},
		{
			name:          "non-root directory pattern",
			rule:          "foo",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/**/foo"},
		},
		{
			name:          "non-root directory with trailing slash",
			rule:          "foo/",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/**/foo/"},
		},
		{
			name:          "rule climbing above base matches nothing, as in git",
			rule:          "../../../../../../foo",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{},
		},
		{
			name:          "base path with metacharacters uses native separator",
			rule:          "node_modules",
			baseDir:       filepath.Join(os.TempDir(), "OneDrive - Foobar (Team1)", "project"),
			invalidRules:  []string{},
			expectedGlobs: []string{path.Join(filepath.ToSlash(os.TempDir()), "OneDrive - Foobar \\(Team1\\)", "project") + "/**/node_modules"},
		},
		{
			// UNC paths (\\server\share) are Windows-only. filepath.Join preserves the \\
			// prefix on Windows but treats \ as literal filename characters on Unix.
			name:           "UNC path with metacharacters",
			rule:           "node_modules",
			baseDir:        filepath.Join("\\\\server", "share", "OneDrive - Foobar (Team1)", "project"),
			invalidRules:   []string{},
			skipNonWindows: true,
			expectedGlobs:  []string{"//server/" + path.Join("share", "OneDrive - Foobar \\(Team1\\)", "project", "**", "node_modules")},
		},
		{
			name:          "Windows drive letter path",
			rule:          "node_modules",
			baseDir:       filepath.Join("C:", string(filepath.Separator), "Users", "someone", "project"),
			invalidRules:  []string{},
			expectedGlobs: []string{"C:/Users/someone/project/**/node_modules"},
		},
		{
			name:          "Windows drive letter path with metacharacters",
			rule:          "node_modules",
			baseDir:       filepath.Join("C:", string(filepath.Separator), "Users", "someone", "OneDrive - Foobar (Team1)", "project"),
			invalidRules:  []string{},
			expectedGlobs: []string{"C:/Users/someone/OneDrive - Foobar \\(Team1\\)/project/**/node_modules"},
		},
		{
			name:          "base path with trailing slash",
			rule:          "node_modules",
			baseDir:       filepath.Join(os.TempDir(), "test") + string(filepath.Separator),
			invalidRules:  []string{},
			expectedGlobs: []string{path.Join(filepath.ToSlash(os.TempDir()), "test") + "/**/node_modules"},
		},
		{
			// Root Local Device path (NT namespace, \??\C:\...). On Windows filepath.ToSlash turns it into
			// /??/C:/... before parseIgnoreRuleToGlobs sees it; "??" is an ordinary path
			// segment and the single leading slash is preserved, so the base survives intact.
			name:           "root local device path preserved",
			rule:           "node_modules",
			baseDir:        filepath.Join("\\??", "C:", string(filepath.Separator), "Users", "someone", "project"),
			invalidRules:   []string{},
			skipNonWindows: true,
			expectedGlobs:  []string{"/??/C:/Users/someone/project/**/node_modules"},
		},
		{
			// Extended-length path (\\?\C:\...). Windows-only because filepath.Join keeps the
			// backslash prefix on Windows but treats \ as literal filename characters on Unix.
			// On Windows filepath.ToSlash turns it into //?/C:/...; joinGlob preserves the
			// leading "//" that path.Clean would otherwise collapse to "/".
			name:           "extended-length path preserved",
			rule:           "node_modules",
			baseDir:        filepath.Join("\\\\?", "C:", string(filepath.Separator), "Users", "someone", "project"),
			invalidRules:   []string{},
			skipNonWindows: true,
			expectedGlobs:  []string{"//?/C:/Users/someone/project/**/node_modules"},
		},
		{
			name:          "foo/** excludes contents, not foo itself",
			rule:          "foo/**",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/foo/*/**"},
		},
		{
			name:          "/foo/** anchored contents, not foo itself",
			rule:          "/foo/**",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/foo/*/**"},
		},
		{
			name:          "negated folder names only that folder",
			rule:          "!src/",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"!/tmp/test/**/src/"},
		},
		{
			name:          "star inside a folder names only one level",
			rule:          "src/*",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/src/*"},
		},
		{
			name:          "**/foo/** floating contents, not foo itself",
			rule:          "**/foo/**",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/**/foo/*/**"},
		},
		{
			name:          "** excludes everything except root",
			rule:          "**",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/*/**"},
		},
		{
			name:          "!foo/** re-includes contents via negation",
			rule:          "!foo/**",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"!/tmp/test/foo/*/**"},
		},
		{
			name:          "foo/**/ with trailing slash matches folders only",
			rule:          "foo/**/",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/foo/*/**/"},
		},
		{
			name:          "!foo/**/ with trailing slash re-includes folders only",
			rule:          "!foo/**/",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"!/tmp/test/foo/*/**/"},
		},
		{
			name:          "doc/frotz with an inner slash anchors to its rule file folder",
			rule:          "doc/frotz",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/doc/frotz"},
		},
		{
			name:          "a/**/b.txt with an inner slash anchors to its rule file folder",
			rule:          "a/**/b.txt",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/a/**/b.txt"},
		},
		{
			name:          "!doc/frotz with an inner slash anchors to its rule file folder",
			rule:          "!doc/frotz",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"!/tmp/test/doc/frotz"},
		},
		{
			name:          "trailing slash is kept by a rule with an inner slash",
			rule:          "doc/frotz/",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/doc/frotz/"},
		},
		{
			name:          "rule without an inner slash floats to any depth",
			rule:          "frotz",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/**/frotz"},
		},
		{
			name:          "glob without an inner slash floats to any depth",
			rule:          "*.log",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/**/*.log"},
		},
		{
			name:          "folder-only rule without an inner slash floats to any depth, keeping its slash",
			rule:          "foo/",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/**/foo/"},
		},
		{
			name:          "rule with a dot-dot segment matches nothing, as in git",
			rule:          "../other/x",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{},
		},
		{
			name:          "rule with a dot-dot segment in the middle matches nothing, as in git",
			rule:          "a/../b",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{},
		},
		{
			name:          "negated rule with a dot-dot segment matches nothing, as in git",
			rule:          "!../x",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{},
		},
		{
			name:          "dots inside a segment are not a dot-dot segment",
			rule:          "a..b/c",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/a..b/c"},
		},
		{
			name:          "leading dot segment is dropped, so ./foo names foo in the rule folder",
			rule:          "./foo",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/foo"},
		},
		{
			name:          "dot segment in the middle is dropped",
			rule:          "foo/./bar",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/foo/bar"},
		},
		{
			name:          "anchored dot segment is dropped",
			rule:          "/./baz",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/baz"},
		},
		{
			name:          "trailing dot segment is dropped",
			rule:          "foo/.",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/foo"},
		},
		{
			name:          "rule that is only a dot keeps the glob it had before dot segments were dropped",
			rule:          ".",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/**"},
		},
		{
			name:          "dot-prefixed name is an ordinary name",
			rule:          ".foo",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/**/.foo"},
		},
		{
			name:          "dot-suffixed name is an ordinary name",
			rule:          "foo.",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/**/foo."},
		},
		{
			name:          "dot-prefixed name in a folder is an ordinary name",
			rule:          "a/.b",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{"/tmp/test/a/.b"},
		},
		{
			name:          "anchored rule under relative root is rooted",
			rule:          "/doc",
			baseDir:       ".",
			invalidRules:  []string{},
			expectedGlobs: []string{"/doc"},
		},
		{
			name:          "unanchored rule under relative root keeps its any-depth globstar",
			rule:          "frotz",
			baseDir:       ".",
			invalidRules:  []string{},
			expectedGlobs: []string{"**/frotz"},
		},
		{
			name:          "anchored rule under relative nested folder is rooted",
			rule:          "/frotz",
			baseDir:       "sub",
			invalidRules:  []string{},
			expectedGlobs: []string{"/sub/frotz"},
		},
		{
			name:          "unanchored rule under relative nested folder is rooted",
			rule:          "frotz",
			baseDir:       "sub",
			invalidRules:  []string{},
			expectedGlobs: []string{"/sub/**/frotz"},
		},
		{
			name:          "double slash rule matches nothing",
			rule:          "//",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{},
		},
		{
			name:          "negated double slash rule matches nothing",
			rule:          "!//",
			baseDir:       "/tmp/test",
			invalidRules:  []string{},
			expectedGlobs: []string{},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.skipNonWindows && runtime.GOOS != "windows" {
				t.Skip("UNC paths only exist on Windows")
			}
			globs := parseIgnoreRuleToGlobs(tc.rule, tc.baseDir, tc.invalidRules, true, true)
			assert.ElementsMatch(t, tc.expectedGlobs, globs,
				"Test Name: %s, Rule: %q, Expected: %v, Got: %v", tc.name, tc.rule, tc.expectedGlobs, globs)
		})
	}
}

// TestParseIgnoreRuleToGlobs_legacyBehavior pins the enableMetacharacterFix=false output with git semantics on.
// The git semantics off output for both metacharacter settings is pinned by TestParseIgnoreRuleToGlobs_WithoutGitSemantics,
// which also covers rule forms such as `*$`. To be removed in future releases.
func TestParseIgnoreRuleToGlobs_legacyBehavior(t *testing.T) {
	testCases := []struct {
		name          string
		rule          string
		baseDir       string
		expectedGlobs []string
	}{
		{
			// Only "$" is escaped in the legacy path; other regex metacharacters are left as-is
			// and can be misinterpreted by the regex-based matcher.
			name:          "only dollar sign is escaped",
			rule:          "*$",
			baseDir:       "/tmp/test",
			expectedGlobs: []string{"/tmp/test/**/*\\$"},
		},
		{
			// Parentheses are regex metacharacters that the legacy path does not escape, so a
			// path/rule containing them can silently fail to match as expected.
			name:          "parentheses are not escaped",
			rule:          "node_modules",
			baseDir:       "/tmp/OneDrive - Foobar (Team1)/project",
			expectedGlobs: []string{"/tmp/OneDrive - Foobar (Team1)/project/**/node_modules"},
		},
		{
			name:          "root directory pattern",
			rule:          "/foo",
			baseDir:       "/tmp/test",
			expectedGlobs: []string{"/tmp/test/foo"},
		},
		{
			name:          "foo/** excludes contents, not foo itself",
			rule:          "foo/**",
			baseDir:       "/tmp/test",
			expectedGlobs: []string{"/tmp/test/foo/*/**"},
		},
		{
			name:          "/foo/** anchored contents, not foo itself",
			rule:          "/foo/**",
			baseDir:       "/tmp/test",
			expectedGlobs: []string{"/tmp/test/foo/*/**"},
		},
		{
			name:          "**/foo/** floating contents, not foo itself",
			rule:          "**/foo/**",
			baseDir:       "/tmp/test",
			expectedGlobs: []string{"/tmp/test/**/foo/*/**"},
		},
		{
			name:          "** excludes everything except root",
			rule:          "**",
			baseDir:       "/tmp/test",
			expectedGlobs: []string{"/tmp/test/*/**"},
		},
		{
			name:          "!foo/** re-includes contents via negation",
			rule:          "!foo/**",
			baseDir:       "/tmp/test",
			expectedGlobs: []string{"!/tmp/test/foo/*/**"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			globs := parseIgnoreRuleToGlobs(tc.rule, tc.baseDir, []string{}, false, true)
			assert.ElementsMatch(t, tc.expectedGlobs, globs,
				"Test Name: %s, Rule: %q, Expected: %v, Got: %v", tc.name, tc.rule, tc.expectedGlobs, globs)
		})
	}
}

// TestHasDotDotSegment pins which rules name a ".." segment. Git matches that name literally, and joining
// would clean it. A backslash separates segments only when it is the path separator (Windows), so the same
// rule is an ordinary name elsewhere.
func TestHasDotDotSegment(t *testing.T) {
	testCases := []struct {
		name               string
		rule               string
		backslashSeparates bool
		expected           bool
	}{
		{name: "empty rule has no dot-dot segment", rule: "", expected: false},
		{name: "dot-dot after a slash", rule: "../x", expected: true},
		{name: "dot-dot in the middle", rule: "a/../b", expected: true},
		{name: "dots inside a segment are not a dot-dot segment", rule: "a..b/c", expected: false},
		{name: "dot-prefixed segment is not a dot-dot segment", rule: "a/.b", expected: false},
		{name: "dot-suffixed segment is not a dot-dot segment", rule: "foo./bar", expected: false},
		{name: "backslash dot-dot is a plain name when backslash is an escape", rule: `/..\x`, expected: false},
		{name: "leading dot-dot after a backslash separator", rule: `/..\x`, backslashSeparates: true, expected: true},
		{name: "dot-dot segments after backslash separators", rule: `foo/..\..\x`, backslashSeparates: true, expected: true},
		{name: "dots inside a segment after a backslash separator", rule: `a..b\c`, backslashSeparates: true, expected: false},
		{name: "drive prefix before a backslash dot-dot", rule: `C:\..\x`, backslashSeparates: true, expected: true},
		{name: "UNC prefix before a slash dot-dot", rule: `//server/C$/../x`, backslashSeparates: true, expected: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, hasDotDotSegment(tc.rule, tc.backslashSeparates), "Rule: %q, backslashSeparates: %v", tc.rule, tc.backslashSeparates)
		})
	}
}

// windowsStyleJoin simulates legacyExactJoin on Windows, where filepath.Join reads a backslash as a separator.
// It lets the escape order be tested on any OS.
func windowsStyleJoin(parts ...string) string {
	normalized := make([]string, len(parts))
	for i, p := range parts {
		normalized[i] = strings.ReplaceAll(p, `\`, "/")
	}
	return escapeSpecialGlobCharsLegacy(joinGlob(normalized...))
}

// TestExactRuleGlobs_legacyEscapesAfterJoin pins that the legacy path escapes the joined glob once, so a
// backslash-separating join never sees an escape backslash.
func TestExactRuleGlobs_legacyEscapesAfterJoin(t *testing.T) {
	testCases := []struct {
		name     string
		rule     string
		baseDir  string
		expected string
	}{
		{
			name:     "unanchored dollar in rule is escaped once",
			rule:     "*$",
			baseDir:  "/tmp/a$b",
			expected: `/tmp/a\$b/**/*\$`,
		},
		{
			name:     "anchored dollar in rule is escaped once",
			rule:     "/*$",
			baseDir:  "/tmp/a$b",
			expected: `/tmp/a\$b/*\$`,
		},
		{
			name:     "UNC admin share keeps its escape",
			rule:     "node_modules",
			baseDir:  `//server/C$/work`,
			expected: `//server/C\$/work/**/node_modules`,
		},
		{
			name:     "escaped trailing space becomes a character class",
			rule:     `foo\ `,
			baseDir:  "/tmp/a$b",
			expected: `/tmp/a\$b/**/foo[ ]`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			globs := exactRuleGlobs(windowsStyleJoin, "", tc.baseDir, tc.rule, identityEscape, true)
			assert.Equal(t, []string{tc.expected}, globs, "Rule: %q, BaseDir: %q", tc.rule, tc.baseDir)
		})
	}
}

// exactRuleGlobsForSeparator runs exactRuleGlobs with the pairing its call site uses: the legacy join for a
// backslash that separates, and the metacharacter fix (path join, escape) where a backslash is an escape.
func exactRuleGlobsForSeparator(backslashSeparates bool, baseDir, rule string) []string {
	if backslashSeparates {
		return exactRuleGlobs(windowsStyleJoin, "", baseDir, rule, identityEscape, true)
	}
	return exactRuleGlobs(joinGlob, "", baseDir, rule, escapeIgnoreRuleMetaChars, false)
}

// TestExactRuleGlobs_backslashSeparatesDotDot pins that only a separating backslash splits a ".." segment.
// Both settings run on every OS because the flag is passed explicitly.
func TestExactRuleGlobs_backslashSeparatesDotDot(t *testing.T) {
	testCases := []struct {
		name               string
		rule               string
		backslashSeparates bool
		expected           []string
	}{
		{name: "anchored dot-dot after a separating backslash matches nothing", rule: `/..\x`, backslashSeparates: true, expected: nil},
		{name: "dot-dot segments after separating backslashes match nothing", rule: `foo/..\..\x`, backslashSeparates: true, expected: nil},
		{name: "anchored dot-dot after an escape backslash is kept", rule: `/..\x`, backslashSeparates: false, expected: []string{`/tmp/test/..\x`}},
		{name: "dot-dot segments after escape backslashes are kept", rule: `foo/..\..\x`, backslashSeparates: false, expected: []string{`/tmp/test/foo/..\..\x`}},
		{name: "dot-dot segment with slashes still matches nothing", rule: `../x`, backslashSeparates: false, expected: nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			globs := exactRuleGlobsForSeparator(tc.backslashSeparates, "/tmp/test", tc.rule)
			assert.Equal(t, tc.expected, globs, "Rule: %q, backslashSeparates: %v", tc.rule, tc.backslashSeparates)
		})
	}
}

// TestParseIgnoreRuleToGlobs_backslashRuleByPath checks the separator flag at each call site. Only the legacy
// join splits on a backslash, and only where filepath.Separator is a backslash (Windows).
func TestParseIgnoreRuleToGlobs_backslashRuleByPath(t *testing.T) {
	legacy := []string{`/tmp/test/..\x`}
	if runtime.GOOS == "windows" {
		legacy = nil
	}
	testCases := []struct {
		name                   string
		enableMetacharacterFix bool
		expectedGlobs          []string
	}{
		{name: "legacy join keeps the backslash as an ordinary name off Windows", enableMetacharacterFix: false, expectedGlobs: legacy},
		{name: "metacharacter fix keeps the backslash as an escape", enableMetacharacterFix: true, expectedGlobs: []string{`/tmp/test/..\x`}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			globs := parseIgnoreRuleToGlobs(`/..\x`, "/tmp/test", []string{}, tc.enableMetacharacterFix, true)
			assert.ElementsMatch(t, tc.expectedGlobs, globs, "enableMetacharacterFix: %v", tc.enableMetacharacterFix)
		})
	}
}

func TestParseIgnoreRuleToGlobs_WithoutGitSemantics(t *testing.T) {
	for _, enableMetacharacterFix := range []bool{false, true} {
		t.Run(fmt.Sprintf("enableMetacharacterFix=%v", enableMetacharacterFix), func(t *testing.T) {
			baseDir := "/base"
			cases := []struct {
				rule     string
				expected []string
			}{
				{"foo/**", []string{"/base/**/foo/**"}},
				{"/foo/**", []string{"/base/foo/**"}},
				{"**/foo/**", []string{"/base/**/foo/**"}},
				{"**", []string{"/base/**"}},
				{"/**", []string{"/base/**"}},
				{"!foo/**", []string{"!/base/**/foo/**"}},
				{"doc/frotz", []string{"/base/**/doc/frotz/**", "/base/**/doc/frotz"}},
				{"/doc/frotz", []string{"/base/doc/frotz/**", "/base/doc/frotz"}},
				{"a/**/b.txt", []string{"/base/**/a/**/b.txt/**", "/base/**/a/**/b.txt"}},
				{"**/a/b", []string{"/base/**/a/b/**", "/base/**/a/b"}},
				{"foo", []string{"/base/**/foo/**", "/base/**/foo"}},
				{"!foo", []string{"!/base/**/foo/**", "!/base/**/foo"}},
				{"foo/", []string{"/base/**/foo/**"}},
				{"a/b/", []string{"/base/**/a/b/**"}},
				{"!foo/", []string{"!/base/**/foo/**"}},
				{"!*/", []string{"!/base/**/*/**"}},
				{"foo/ ", []string{"/base/**/foo/ /**", "/base/**/foo/ "}},
				{`trail\ `, []string{`/base/**/trail\ /**`, `/base/**/trail\ `}},
				{"src/*", []string{"/base/**/src/*/**", "/base/**/src/*"}},
				{"/foo/", []string{"/base/foo/**"}},
				{"**/foo/", []string{"/base/**/foo/**"}},
				{"**/foo", []string{"/base/**/foo/**", "/base/**/foo"}},
				{"!/foo/", []string{"!/base/foo/**"}},
				{"*", []string{"/base/**/*/**", "/base/**/*"}},
				{"*.log", []string{"/base/**/*.log/**", "/base/**/*.log"}},
				{"*$", []string{`/base/**/*\$/**`, `/base/**/*\$`}},
			}
			for _, tc := range cases {
				t.Run(fmt.Sprintf("%q", tc.rule), func(t *testing.T) {
					expected := tc.expected
					// The legacy parser joins with filepath.Join, which reads the backslash as a separator on Windows.
					if runtime.GOOS == "windows" && !enableMetacharacterFix && strings.Contains(tc.rule, `\`) {
						expected = []string{"/base/**/trail/ /**", "/base/**/trail/ "}
					}
					globs := parseIgnoreRuleToGlobs(tc.rule, baseDir, []string{}, enableMetacharacterFix, false)
					assert.ElementsMatch(t, expected, globs,
						"Rule: %q, Expected: %v, Got: %v", tc.rule, expected, globs)
				})
			}
		})
	}
}

// The same three rules in .snyk, .dcignore and .gitignore, with FF_FILE_FILTER_GIT_SEMANTICS off.
// Each rule file contributes its own copy of the translated globs.
var withoutGitSemanticsRules = []string{"doc/frotz", "!src", "foo/"}

func withoutGitSemanticsGlobs(base string) []string {
	return []string{
		base + "/**/doc/frotz/**",
		base + "/**/doc/frotz",
		"!" + base + "/**/src/**",
		"!" + base + "/**/src",
		base + "/**/foo/**",
	}
}

func TestFileFilter_GetRules_WithoutGitSemanticsTranslatesRuleFiles(t *testing.T) {
	root := t.TempDir()
	createFileInPath(t, filepath.Join(root, ".snyk"), []byte("version: v1.25.1\nexclude:\n  global:\n    - doc/frotz\n    - \"!src\"\n    - foo/\n"))
	createFileInPath(t, filepath.Join(root, ".dcignore"), []byte(strings.Join(withoutGitSemanticsRules, "\n")+"\n"))

	fileFilter := NewFileFilter(root, &log.Logger, WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_GIT_SEMANTICS: false})))
	globs, err := fileFilter.GetRules([]string{".snyk", ".dcignore"})
	require.NoError(t, err)

	perFile := withoutGitSemanticsGlobs(filepath.ToSlash(root))
	expected := append([]string{"**/.git/**"}, perFile...)
	expected = append(expected, perFile...)
	assert.ElementsMatch(t, expected, globs)
}

func TestFileFilter_GetRules_WithoutGitSemanticsTranslatesGitignoreWithTrackedFiles(t *testing.T) {
	root := t.TempDir()
	createFileInPath(t, filepath.Join(root, ".gitignore"), []byte(strings.Join(withoutGitSemanticsRules, "\n")+"\n"))

	fileFilter := NewFileFilter(root, &log.Logger, WithConfig(newTestConfig(map[string]bool{
		FF_FILE_FILTER_GIT_SEMANTICS:       false,
		FF_GITIGNORE_RESPECT_TRACKED_FILES: true,
	})))
	globs, err := fileFilter.GetRules([]string{".gitignore"})
	require.NoError(t, err)

	expected := []string{"**/.git/**"}
	for _, glob := range withoutGitSemanticsGlobs(filepath.ToSlash(root)) {
		expected = append(expected, gitIgnoreGlobPrefix+glob)
	}
	assert.ElementsMatch(t, expected, globs)
}

func TestParseIgnoreRuleToGlobs_TrailingWhitespaceLikeGit(t *testing.T) {
	for _, enableMetacharacterFix := range []bool{false, true} {
		t.Run(fmt.Sprintf("enableMetacharacterFix=%v", enableMetacharacterFix), func(t *testing.T) {
			for _, rule := range []string{"vendor/**\r", "vendor/**  ", "vendor/**  \r"} {
				t.Run(fmt.Sprintf("%q", rule), func(t *testing.T) {
					expected := parseIgnoreRuleToGlobs("vendor/**", "/base", []string{}, enableMetacharacterFix, true)
					assert.Equal(t, expected, parseIgnoreRuleToGlobs(rule, "/base", []string{}, enableMetacharacterFix, true))
				})
			}
		})
	}

	t.Run("an escaped trailing space is written as a character class", func(t *testing.T) {
		for _, enableMetacharacterFix := range []bool{false, true} {
			globs := parseIgnoreRuleToGlobs(`trail\  `, "/base", []string{}, enableMetacharacterFix, true)
			assert.Equal(t, []string{"/base/**/trail[ ]"}, globs, "metacharacter fix %v", enableMetacharacterFix)
		}
	})

	t.Run("a trailing backslash without a space is kept", func(t *testing.T) {
		assert.Equal(t, `foo\`, trimTrailingWhitespace(`foo\`))
	})

	t.Run("a space after an even number of backslashes is trimmed", func(t *testing.T) {
		assert.Equal(t, `foo\\`, trimTrailingWhitespace(`foo\\ `))
	})

	t.Run("a negation of only whitespace has no globs", func(t *testing.T) {
		assert.Empty(t, parseIgnoreRuleToGlobs("!  ", "/base", []string{}, true, true))
	})

	t.Run("a rule of only whitespace has no globs", func(t *testing.T) {
		assert.Empty(t, parseIgnoreRuleToGlobs("  ", "/base", []string{}, true, true))
	})

	t.Run("trailing whitespace stays with git semantics off", func(t *testing.T) {
		globs := parseIgnoreRuleToGlobs("vendor/**\r", "/base", []string{}, true, false)
		assert.Equal(t, []string{"/base/**/vendor/**\r/**", "/base/**/vendor/**\r"}, globs)
	})
}

// CLI-1648: .gitignore filtering on paths with regex metacharacters follows the metacharacter-fix feature flag.
func TestFileFilter_MetacharacterFixToggle(t *testing.T) {
	setup := func(t *testing.T) (base, nodeModulesFile, appFile string) {
		t.Helper()
		base = filepath.Join(t.TempDir(), "OneDrive - Foobar (Team1)", "repo")
		nodeModulesFile = filepath.Join(base, "node_modules", "lib", "index.js")
		appFile = filepath.Join(base, "app.js")
		createFileInPath(t, nodeModulesFile, []byte("x"))
		createFileInPath(t, appFile, []byte("x"))
		createFileInPath(t, filepath.Join(base, ".gitignore"), []byte("node_modules\n"))
		return base, nodeModulesFile, appFile
	}

	filterFiles := func(t *testing.T, fileFilter *FileFilter) []string {
		t.Helper()
		globs, err := fileFilter.GetRules([]string{".gitignore"})
		assert.NoError(t, err)

		var filtered []string
		for f := range fileFilter.GetFilteredFiles(fileFilter.GetAllFiles(), globs) {
			filtered = append(filtered, f)
		}
		return filtered
	}

	t.Run("flag off reproduces the legacy behavior", func(t *testing.T) {
		base, nodeModulesFile, appFile := setup(t)
		config := newTestConfig(map[string]bool{FF_FILE_FILTER_METACHARACTER_FIX: false})
		fileFilter := NewFileFilter(base, &log.Logger, WithConfig(config))

		filtered := filterFiles(t, fileFilter)
		assert.Contains(t, filtered, appFile, "app.js should be scanned")
		assert.Contains(t, filtered, nodeModulesFile,
			"legacy behavior: node_modules is NOT excluded when the base path has metacharacters")
	})

	t.Run("flag unset behaves like the flag being off", func(t *testing.T) {
		base, nodeModulesFile, appFile := setup(t)
		fileFilter := NewFileFilter(base, &log.Logger, WithConfig(newTestConfig(nil)))

		filtered := filterFiles(t, fileFilter)
		assert.Contains(t, filtered, appFile, "app.js should be scanned")
		assert.Contains(t, filtered, nodeModulesFile, "legacy behavior reproduced")
	})

	t.Run("flag on excludes node_modules correctly", func(t *testing.T) {
		base, nodeModulesFile, appFile := setup(t)
		config := newTestConfig(map[string]bool{FF_FILE_FILTER_METACHARACTER_FIX: true})
		fileFilter := NewFileFilter(base, &log.Logger, WithConfig(config))

		filtered := filterFiles(t, fileFilter)
		assert.Contains(t, filtered, appFile, "app.js should be scanned")
		assert.NotContains(t, filtered, nodeModulesFile,
			"flag on: node_modules must be excluded even though the base path has metacharacters")
	})

	t.Run("no config keeps the fix disabled", func(t *testing.T) {
		base, nodeModulesFile, appFile := setup(t)
		fileFilter := NewFileFilter(base, &log.Logger)

		filtered := filterFiles(t, fileFilter)
		assert.Contains(t, filtered, appFile, "app.js should be scanned")
		assert.Contains(t, filtered, nodeModulesFile,
			"without a config the fix defaults to disabled, reproducing the legacy behavior")
	})
}

func TestFileFilter_SlashPatternInGitIgnore(t *testing.T) {
	t.Run("gitignore with single slash has no effect", func(t *testing.T) {
		tempDir := t.TempDir()

		// Create test files
		files := []string{
			"file1.txt",
			"file2.txt",
			"subdir/file3.txt",
			"subdir/nested/file4.txt",
		}

		for _, file := range files {
			filePath := filepath.Join(tempDir, file)
			createFileInPath(t, filePath, []byte("test content"))
		}

		// Create .gitignore with "/"
		gitignorePath := filepath.Join(tempDir, ".gitignore")
		createFileInPath(t, gitignorePath, []byte("/"))

		// Test file filtering
		fileFilter := NewFileFilter(tempDir, &log.Logger)
		rules, err := fileFilter.GetRules([]string{".gitignore"})
		assert.NoError(t, err)

		// Should only have default rules since "/" has no effect
		assert.Equal(t, fileFilter.defaultRules, rules, "Rules should only contain default rules")

		// Get all files and filter them
		allFiles := fileFilter.GetAllFiles()
		filteredFiles := fileFilter.GetFilteredFiles(allFiles, rules)

		// Collect filtered files
		var filteredFilesList []string
		for file := range filteredFiles {
			relPath, err := filepath.Rel(tempDir, file)
			assert.NoError(t, err)
			// Normalize path separators for cross-platform compatibility
			filteredFilesList = append(filteredFilesList, filepath.ToSlash(relPath))
		}

		// With "/" pattern, no files should be ignored (all files pass through)
		expectedFiles := []string{".gitignore", "file1.txt", "file2.txt", "subdir/file3.txt", "subdir/nested/file4.txt"}
		assert.ElementsMatch(t, expectedFiles, filteredFilesList, "All files should pass through filter")
	})

	t.Run("gitignore with /* ignores all files", func(t *testing.T) {
		tempDir := t.TempDir()

		// Create test files
		files := []string{
			"file1.txt",
			"file2.txt",
			"subdir/file3.txt",
		}

		for _, file := range files {
			filePath := filepath.Join(tempDir, file)
			createFileInPath(t, filePath, []byte("test content"))
		}

		// Create .gitignore with "/*"
		gitignorePath := filepath.Join(tempDir, ".gitignore")
		createFileInPath(t, gitignorePath, []byte("/*"))

		// Test file filtering
		fileFilter := NewFileFilter(tempDir, &log.Logger)
		rules, err := fileFilter.GetRules([]string{".gitignore"})
		assert.NoError(t, err)

		// Get all files and filter them
		allFiles := fileFilter.GetAllFiles()
		filteredFiles := fileFilter.GetFilteredFiles(allFiles, rules)

		// Collect filtered files
		var filteredFilesList []string
		for file := range filteredFiles {
			filteredFilesList = append(filteredFilesList, file)
		}

		// With "/*" pattern, all files should be ignored
		assert.Empty(t, filteredFilesList, "All files should be filtered out with /* pattern")
	})
}

func TestDotSnykExclude_isExpired(t *testing.T) {
	expiryTests := []struct {
		name        string
		expires     string
		expected    bool
		expectError bool
	}{
		{
			name:        "ISO 8601",
			expires:     "2000-01-01T00:00:00Z",
			expected:    true,
			expectError: false,
		},
		{
			name:        "Javascript ISO format (YYYY-MM-DDThh:mm:ss.fffZ)",
			expires:     "2000-12-31T00:00:00.000Z",
			expected:    true,
			expectError: false,
		},
		{
			name:        "Date only format (YYYY-MM-DD)",
			expires:     "2000-12-31",
			expected:    true,
			expectError: false,
		},
		{
			name:        "RFC 2822",
			expires:     "Mon, 01 Jan 3000 00:00:00 +0000",
			expected:    false,
			expectError: false,
		},
		{
			name:        "invalid timestamp",
			expires:     "invalid timestamp",
			expected:    false,
			expectError: true,
		},
		{
			name:        "no expiry",
			expires:     "",
			expected:    false,
			expectError: false,
		},
	}
	for _, test := range expiryTests {
		t.Run(test.name, func(t *testing.T) {
			exclude := newDotSnykExclude("test/path", test.expires)
			isExpired, err := exclude.IsExpired()
			if test.expectError {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, test.expected, isExpired)
		})
	}
}

type gitTrackedFilesTestCase struct {
	files        map[string]string
	trackedFiles []string
	ruleFiles    map[string]string
	noGitRepo    bool
}

func TestFileFilter_GitTrackedFilesNotFiltered(t *testing.T) {
	testCase := gitTrackedFilesTestCase{
		files: map[string]string{
			"tracked.log":   "tracked but ignored",
			"untracked.log": "untracked and ignored",
			"regular.txt":   "regular file",
		},
		trackedFiles: []string{"tracked.log", "regular.txt"},
		ruleFiles: map[string]string{
			".gitignore": "*.log\n",
		},
	}

	t.Run("committed files are not filtered even if they match gitignore", func(t *testing.T) {
		root, worktree := setupGitTrackedFilesTestCase(t, testCase)
		_, err := worktree.Commit("initial commit", &git.CommitOptions{
			Author: &object.Signature{
				Name:  "Test",
				Email: "test@test.com",
				When:  time.Now(),
			},
		})
		require.NoError(t, err)

		assertGitTrackedFiles(t, root, []string{".gitignore"}, false, []string{
			".gitignore",
			"regular.txt",
		})
		assertGitTrackedFiles(t, root, []string{".gitignore"}, true, []string{
			".gitignore",
			"regular.txt",
			"tracked.log",
		})
	})

	t.Run("staged but uncommitted files are not filtered even if they match gitignore", func(t *testing.T) {
		root, _ := setupGitTrackedFilesTestCase(t, testCase)

		assertGitTrackedFiles(t, root, []string{".gitignore"}, false, []string{
			".gitignore",
			"regular.txt",
		})
		assertGitTrackedFiles(t, root, []string{".gitignore"}, true, []string{
			".gitignore",
			"regular.txt",
			"tracked.log",
		})
	})

	t.Run("nested gitignore preserves matching tracked files", func(t *testing.T) {
		nestedTestCase := gitTrackedFilesTestCase{
			files: map[string]string{
				"src/tracked.generated.js":   "tracked",
				"src/untracked.generated.js": "untracked",
				"src/regular.js":             "regular",
			},
			trackedFiles: []string{"src/tracked.generated.js"},
			ruleFiles: map[string]string{
				"src/.gitignore": "*.generated.js\n",
			},
		}
		root, _ := setupGitTrackedFilesTestCase(t, nestedTestCase)

		assertGitTrackedFiles(t, root, []string{".gitignore"}, false, []string{
			"src/.gitignore",
			"src/regular.js",
		})
		assertGitTrackedFiles(t, root, []string{".gitignore"}, true, []string{
			"src/.gitignore",
			"src/regular.js",
			"src/tracked.generated.js",
		})
	})

	t.Run("dcignore still excludes tracked files matching gitignore", func(t *testing.T) {
		dcignoreTestCase := gitTrackedFilesTestCase{
			files: map[string]string{
				"vendored.log": "vendored",
				"regular.txt":  "regular",
			},
			trackedFiles: []string{"vendored.log"},
			ruleFiles: map[string]string{
				".gitignore": "vendored.log\n",
				".dcignore":  "vendored.log\n",
			},
		}
		root, _ := setupGitTrackedFilesTestCase(t, dcignoreTestCase)

		assertGitTrackedFiles(t, root, []string{".gitignore", ".dcignore"}, true, []string{
			".dcignore",
			".gitignore",
			"regular.txt",
		})
	})

	t.Run("snyk exclusion still excludes tracked files matching gitignore", func(t *testing.T) {
		snykTestCase := gitTrackedFilesTestCase{
			files: map[string]string{
				"secret.log":  "secret",
				"regular.txt": "regular",
			},
			trackedFiles: []string{"secret.log"},
			ruleFiles: map[string]string{
				".gitignore": "secret.log\n",
				".snyk": "exclude:\n" +
					"  global:\n" +
					"    - secret.log\n",
			},
		}
		root, _ := setupGitTrackedFilesTestCase(t, snykTestCase)

		assertGitTrackedFiles(t, root, []string{".gitignore", ".snyk"}, true, []string{
			".gitignore",
			".snyk",
			"regular.txt",
		})
	})

	t.Run("tracked files in an ignored directory are preserved", func(t *testing.T) {
		directoryTestCase := gitTrackedFilesTestCase{
			files: map[string]string{
				"build/tracked.js":   "tracked",
				"build/untracked.js": "untracked",
				"regular.js":         "regular",
			},
			trackedFiles: []string{"build/tracked.js"},
			ruleFiles: map[string]string{
				".gitignore": "build/\n",
			},
		}
		root, _ := setupGitTrackedFilesTestCase(t, directoryTestCase)

		assertGitTrackedFiles(t, root, []string{".gitignore"}, false, []string{
			".gitignore",
			"regular.js",
		})
		assertGitTrackedFiles(t, root, []string{".gitignore"}, true, []string{
			".gitignore",
			"build/tracked.js",
			"regular.js",
		})
	})

	t.Run("gitignore negation remains effective", func(t *testing.T) {
		negationTestCase := gitTrackedFilesTestCase{
			files: map[string]string{
				"gen/drop.js": "drop",
				"gen/keep.js": "keep",
				"regular.js":  "regular",
			},
			ruleFiles: map[string]string{
				".gitignore": "gen/*.js\n!gen/keep.js\n",
			},
		}
		root, _ := setupGitTrackedFilesTestCase(t, negationTestCase)

		expected := []string{
			".gitignore",
			"gen/keep.js",
			"regular.js",
		}
		assertGitTrackedFiles(t, root, []string{".gitignore"}, false, expected)
		assertGitTrackedFiles(t, root, []string{".gitignore"}, true, expected)
	})

	t.Run("files removed from the index remain excluded", func(t *testing.T) {
		removedTestCase := gitTrackedFilesTestCase{
			files: map[string]string{
				"removed.log": "removed",
				"regular.txt": "regular",
			},
			trackedFiles: []string{"removed.log"},
			ruleFiles: map[string]string{
				".gitignore": "removed.log\n",
			},
		}
		root, _ := setupGitTrackedFilesTestCase(t, removedTestCase)
		repo, err := git.PlainOpen(root)
		require.NoError(t, err)
		gitIndex, err := repo.Storer.Index()
		require.NoError(t, err)
		_, err = gitIndex.Remove("removed.log")
		require.NoError(t, err)
		require.NoError(t, repo.Storer.SetIndex(gitIndex))

		assertGitTrackedFiles(t, root, []string{".gitignore"}, true, []string{
			".gitignore",
			"regular.txt",
		})
	})

	t.Run("tracked files missing from the worktree do not affect filtering", func(t *testing.T) {
		missingTestCase := gitTrackedFilesTestCase{
			files: map[string]string{
				"gone.log":    "gone",
				"regular.txt": "regular",
			},
			trackedFiles: []string{"gone.log"},
			ruleFiles: map[string]string{
				".gitignore": "gone.log\n",
			},
		}
		root, _ := setupGitTrackedFilesTestCase(t, missingTestCase)
		require.NoError(t, os.Remove(filepath.Join(root, "gone.log")))

		assertGitTrackedFiles(t, root, []string{".gitignore"}, true, []string{
			".gitignore",
			"regular.txt",
		})
	})

	t.Run("feature flag is a no-op when no matching file is tracked", func(t *testing.T) {
		noTrackedMatchTestCase := gitTrackedFilesTestCase{
			files: map[string]string{
				"ignored.log": "ignored",
				"regular.txt": "regular",
			},
			trackedFiles: []string{"regular.txt"},
			ruleFiles: map[string]string{
				".gitignore": "*.log\n",
			},
		}
		root, _ := setupGitTrackedFilesTestCase(t, noTrackedMatchTestCase)

		expected := []string{
			".gitignore",
			"regular.txt",
		}
		assertGitTrackedFiles(t, root, []string{".gitignore"}, false, expected)
		assertGitTrackedFiles(t, root, []string{".gitignore"}, true, expected)
	})

	t.Run("outside a git repository keeps legacy filtering", func(t *testing.T) {
		noGitTestCase := gitTrackedFilesTestCase{
			files: map[string]string{
				"ignored.log": "ignored",
				"regular.txt": "regular",
			},
			ruleFiles: map[string]string{
				".gitignore": "*.log\n",
			},
			noGitRepo: true,
		}
		root, _ := setupGitTrackedFilesTestCase(t, noGitTestCase)

		assertGitTrackedFiles(t, root, []string{".gitignore"}, true, []string{
			".gitignore",
			"regular.txt",
		})
	})

	t.Run("scanning a repository subdirectory resolves tracked files from the repository root", func(t *testing.T) {
		subdirectoryTestCase := gitTrackedFilesTestCase{
			files: map[string]string{
				"src/tracked.generated.js":   "tracked",
				"src/untracked.generated.js": "untracked",
				"src/regular.js":             "regular",
			},
			trackedFiles: []string{"src/tracked.generated.js"},
			ruleFiles: map[string]string{
				"src/.gitignore": "*.generated.js\n",
			},
		}
		root, _ := setupGitTrackedFilesTestCase(t, subdirectoryTestCase)
		scanRoot := filepath.Join(root, "src")

		assertGitTrackedFiles(t, scanRoot, []string{".gitignore"}, false, []string{
			".gitignore",
			"regular.js",
		})
		assertGitTrackedFiles(t, scanRoot, []string{".gitignore"}, true, []string{
			".gitignore",
			"regular.js",
			"tracked.generated.js",
		})
	})

	t.Run("scanning through a symlinked parent preserves tracked files", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation may require elevated privileges on Windows")
		}

		root, _ := setupGitTrackedFilesTestCase(t, testCase)
		symlinkedParent := filepath.Join(t.TempDir(), "repo-parent")
		err := os.Symlink(filepath.Dir(root), symlinkedParent)
		require.NoError(t, err)
		scanRoot := filepath.Join(symlinkedParent, filepath.Base(root))

		assertGitTrackedFiles(t, scanRoot, []string{".gitignore"}, true, []string{
			".gitignore",
			"regular.txt",
			"tracked.log",
		})
	})
}

func TestFileFilter_GetRulesIdentifiesGitignoreRules(t *testing.T) {
	testCase := gitTrackedFilesTestCase{
		ruleFiles: map[string]string{
			".gitignore": "*.log\n",
			".dcignore":  "*.tmp\n",
			".snyk": "exclude:\n" +
				"  global:\n" +
				"    - secret.txt\n",
		},
		noGitRepo: true,
	}
	root, _ := setupGitTrackedFilesTestCase(t, testCase)

	tests := []struct {
		name           string
		ruleFile       string
		featureEnabled bool
		expectPrefix   bool
	}{
		{
			name:           "enabled gitignore",
			ruleFile:       ".gitignore",
			featureEnabled: true,
			expectPrefix:   true,
		},
		{
			name:           "disabled gitignore",
			ruleFile:       ".gitignore",
			featureEnabled: false,
			expectPrefix:   false,
		},
		{
			name:           "dcignore",
			ruleFile:       ".dcignore",
			featureEnabled: true,
			expectPrefix:   false,
		},
		{
			name:           "snyk",
			ruleFile:       ".snyk",
			featureEnabled: true,
			expectPrefix:   false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := newTestConfig(map[string]bool{
				FF_FILE_FILTER_METACHARACTER_FIX:   true,
				FF_GITIGNORE_RESPECT_TRACKED_FILES: test.featureEnabled,
			})
			fileFilter := NewFileFilter(root, &log.Logger, WithConfig(config))
			rules, err := fileFilter.GetRules([]string{test.ruleFile})
			require.NoError(t, err)
			require.Greater(t, len(rules), len(fileFilter.defaultRules))

			for _, rule := range rules[len(fileFilter.defaultRules):] {
				assert.Equal(t, test.expectPrefix, strings.HasPrefix(rule, gitIgnoreGlobPrefix))
			}
		})
	}
}

// Guard, not a regression test: file_filter.go reads only the worktree index, so this passes without the openRepository fix too.
func TestFileFilter_GetFilteredFiles_keepsTrackedFilesInLinkedWorktree(t *testing.T) {
	mainDir := gitworktree.NewMainRepo(t)
	worktreeDir := gitworktree.NewHandBuiltWorktree(t, mainDir)
	for name, content := range map[string]string{
		".gitignore":    "*.log\n",
		"tracked.log":   "tracked and ignored",
		"untracked.log": "untracked and ignored",
		"regular.txt":   "regular file",
	} {
		createFileInPath(t, filepath.Join(worktreeDir, name), []byte(content))
	}
	gitworktree.StageInWorktreeIndex(t, worktreeDir, ".gitignore", "tracked.log", "regular.txt")

	pointerFile := filepath.Join(worktreeDir, ".git")
	info, err := os.Stat(pointerFile)
	require.NoError(t, err)
	require.False(t, info.IsDir(), "linked worktree .git must be a pointer file, not a directory")

	fileFilter := NewFileFilter(worktreeDir, &log.Logger, WithConfig(newTestConfig(map[string]bool{
		FF_GITIGNORE_RESPECT_TRACKED_FILES: true,
	})))
	unfiltered := drainFilteredFiles(t, fileFilter.GetAllFiles())
	require.Contains(t, unfiltered, pointerFile)

	filtered := runFileFilter(t, fileFilter, ".gitignore")
	assert.NotContains(t, filtered, pointerFile)

	assertGitTrackedFiles(t, worktreeDir, []string{".gitignore"}, true, []string{
		".gitignore",
		"tracked.log",
		"regular.txt",
	})
}

// TestFileFilter_GetFilteredFiles_relativeRootAnchorsRules pins that a relative scan root keeps anchored rules
// anchored to the rule file's folder, as git does.
func TestFileFilter_GetFilteredFiles_relativeRootAnchorsRules(t *testing.T) {
	ruleFiles := map[string]string{
		".gitignore":     "/doc\n",
		"sub/.gitignore": "/frotz\n",
	}
	files := []string{"doc/x", "a/doc/x", "sub/frotz", "sub/a/frotz", "x/sub/frotz"}
	expected := []string{"a/doc/x", "sub/a/frotz", "x/sub/frotz"}

	testCases := []struct {
		name string
		root func(dir string) string
	}{
		{name: "relative root", root: func(string) string { return "." }},
		{name: "absolute root", root: func(dir string) string { return dir }},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			for name, content := range ruleFiles {
				createFileInPath(t, filepath.Join(dir, name), []byte(content))
			}
			for _, name := range files {
				createFileInPath(t, filepath.Join(dir, name), []byte("content"))
			}

			root := tc.root(dir)
			config := newTestConfig(map[string]bool{FF_FILE_FILTER_GIT_SEMANTICS: true})
			filtered := runFileFilter(t, NewFileFilter(root, &log.Logger, WithConfig(config)), ".gitignore")

			kept := make([]string, 0, len(filtered))
			for _, file := range filtered {
				if strings.HasPrefix(filepath.Base(file), ".gitignore") {
					continue
				}
				relativePath, err := filepath.Rel(root, file)
				require.NoError(t, err)
				kept = append(kept, filepath.ToSlash(relativePath))
			}
			assert.ElementsMatch(t, expected, kept)
		})
	}
}

func setupGitTrackedFilesTestCase(t *testing.T, testCase gitTrackedFilesTestCase) (string, *git.Worktree) {
	t.Helper()

	root := t.TempDir()
	for file, content := range testCase.files {
		createFileInPath(t, filepath.Join(root, file), []byte(content))
	}

	var worktree *git.Worktree
	if !testCase.noGitRepo {
		repo, err := git.PlainInit(root, false)
		require.NoError(t, err)
		worktree, err = repo.Worktree()
		require.NoError(t, err)
		for _, file := range testCase.trackedFiles {
			_, err = worktree.Add(file)
			require.NoError(t, err)
		}
	}

	for file, content := range testCase.ruleFiles {
		createFileInPath(t, filepath.Join(root, file), []byte(content))
	}
	return root, worktree
}

func assertGitTrackedFiles(t *testing.T, root string, ruleFiles []string, featureFlagEnabled bool, expected []string) {
	t.Helper()

	for _, metacharacterFixEnabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("metacharacter_fix=%t", metacharacterFixEnabled), func(t *testing.T) {
			config := newTestConfig(map[string]bool{
				FF_FILE_FILTER_METACHARACTER_FIX:   metacharacterFixEnabled,
				FF_GITIGNORE_RESPECT_TRACKED_FILES: featureFlagEnabled,
			})

			filteredFiles := runFileFilter(t, NewFileFilter(root, &log.Logger, WithConfig(config)), ruleFiles...)
			actual := make([]string, 0, len(filteredFiles))
			for _, file := range filteredFiles {
				relativePath, err := filepath.Rel(root, file)
				require.NoError(t, err)
				actual = append(actual, filepath.ToSlash(relativePath))
			}

			assert.ElementsMatch(t, expected, actual)
		})
	}
}

// runFileFilter applies ruleFiles with the given FileFilter and returns the files that survive filtering.
func runFileFilter(t *testing.T, fileFilter *FileFilter, ruleFiles ...string) []string {
	t.Helper()

	rules, err := fileFilter.GetRules(ruleFiles)
	require.NoError(t, err)

	return drainFilteredFiles(t, fileFilter.GetFilteredFiles(fileFilter.GetAllFiles(), rules))
}

func drainFilteredFiles(t *testing.T, filesCh <-chan string) []string {
	t.Helper()

	var filteredFiles []string
	for file := range filesCh {
		filteredFiles = append(filteredFiles, file)
	}

	return filteredFiles
}

// newMetricsRecorder prevents shared values leaking between tests.
func newMetricsRecorder(t *testing.T) *metrics.RecorderFake {
	t.Helper()
	metrics.ResetAccumulated()
	return metrics.NewRecorderFake()
}

type filterMetrics struct {
	ints  map[string]int
	bools map[string]bool
}

// recordedMetrics groups what a recorder saw by variant, asserting the fixed
// "file-filter.<variant>.<metric>" shape of every key on the way, except for
// metricFileFilterVariantBothFixes, whose keys drop the variant segment: "file-filter.<metric>".
func recordedMetrics(t *testing.T, recorder *metrics.RecorderFake) map[string]filterMetrics {
	t.Helper()

	knownVariants := []string{
		metricVariantLegacy,
		metriVariantMetacharFix,
		metricVariantTrackedFiles,
	}

	recorded := map[string]filterMetrics{}
	variantFor := func(key string) (filterMetrics, string) {
		rest, ok := strings.CutPrefix(key, metricPrefix+".")
		require.True(t, ok, "metric key %q must start with %q", key, metricPrefix+".")

		// Preserve dots within the metric name, such as "filter.durationMs".
		variant, metric := metricVariantBothFixes, rest
		for _, known := range knownVariants {
			if m, hasVariant := strings.CutPrefix(rest, known+"."); hasVariant {
				variant, metric = known, m
				break
			}
		}

		group, ok := recorded[variant]
		if !ok {
			group = filterMetrics{ints: map[string]int{}, bools: map[string]bool{}}
			recorded[variant] = group
		}
		return group, metric
	}

	for key, value := range recorder.IntValues {
		variant, metric := variantFor(key)
		variant.ints[metric] = value
	}

	for key, value := range recorder.BoolValues {
		variant, metric := variantFor(key)
		variant.bools[metric] = value
	}

	return recorded
}

func TestFileFilter_Metrics(t *testing.T) {
	// newRepo creates a directory holding a .gitignore plus one file that survives filtering.
	newRepo := func(t *testing.T) string {
		t.Helper()
		root := t.TempDir()
		createFileInPath(t, filepath.Join(root, ".gitignore"), []byte("ignored.txt\n"))
		createFileInPath(t, filepath.Join(root, "ignored.txt"), []byte("x"))
		createFileInPath(t, filepath.Join(root, "file.txt"), []byte("x"))
		return root
	}

	for _, test := range []struct {
		name                string
		metacharacterFix    bool
		respectTrackedFiles bool
		expectedVariant     string
	}{
		{name: "neither fix", expectedVariant: metricVariantLegacy},
		{name: "metacharacter fix only", metacharacterFix: true, expectedVariant: metriVariantMetacharFix},
		{name: "respect tracked files only", respectTrackedFiles: true, expectedVariant: metricVariantTrackedFiles},
		{name: "both fixes", metacharacterFix: true, respectTrackedFiles: true, expectedVariant: metricVariantBothFixes},
	} {
		t.Run("records every metric under the variant of the run, "+test.name, func(t *testing.T) {
			recorder := newMetricsRecorder(t)
			config := newTestConfig(map[string]bool{
				FF_FILE_FILTER_METACHARACTER_FIX:   test.metacharacterFix,
				FF_GITIGNORE_RESPECT_TRACKED_FILES: test.respectTrackedFiles,
				FF_FILE_FILTER_GIT_SEMANTICS:       true,
			})
			fileFilter := NewFileFilter(newRepo(t), &log.Logger, WithConfig(config), WithMetrics(recorder))

			runFileFilter(t, fileFilter, ".gitignore")

			recorded := recordedMetrics(t, recorder)
			require.Equal(t, []string{test.expectedVariant}, slices.Collect(maps.Keys(recorded)),
				"a run reports under its variant and no other")

			variant := recorded[test.expectedVariant]

			// Durations vary, so compare only their presence.
			for _, duration := range []string{metricFilterDurationMs, metricRulesBuildDurationMs} {
				assert.Contains(t, variant.ints, duration)
				delete(variant.ints, duration)
			}

			assert.Equal(t, map[string]int{
				// .gitignore, ignored.txt and file.txt are walked
				metricFilterInputFileCount: 3,
				// .gitignore and file.txt pass the filter, ignored.txt does not
				metricFilterOutputFileCount: 2,
			}, variant.ints)

			assert.Equal(t, map[string]bool{
				metricFeatureMetacharFix:  test.metacharacterFix,
				metricFeatureTrackedFiles: test.respectTrackedFiles,
				metricFeatureGitSemantics: true,
			}, variant.bools)
		})
	}

	t.Run("aggregates runs into one value per key", func(t *testing.T) {
		for _, test := range []struct {
			name     string
			filters  int
			runsEach int
		}{
			{name: "repeated runs of one FileFilter", filters: 1, runsEach: 2},
			{name: "one run each of several FileFilters", filters: 3, runsEach: 1},
		} {
			t.Run(test.name, func(t *testing.T) {
				recorder := newMetricsRecorder(t)
				config := newTestConfig(map[string]bool{FF_FILE_FILTER_METACHARACTER_FIX: true})
				totalRuns := test.filters * test.runsEach

				for range test.filters {
					fileFilter := NewFileFilter(newRepo(t), &log.Logger, WithConfig(config), WithMetrics(recorder))

					rules, err := fileFilter.GetRules([]string{".gitignore"})
					require.NoError(t, err)
					for range test.runsEach {
						drainFilteredFiles(t, fileFilter.GetFilteredFiles(fileFilter.GetAllFiles(), rules))
					}
				}

				variant := recordedMetrics(t, recorder)[metriVariantMetacharFix]
				assert.Equal(t, totalRuns*3, variant.ints[metricFilterInputFileCount])
				assert.Equal(t, totalRuns*2, variant.ints[metricFilterOutputFileCount])
			})
		}
	})

	// Run under -race to cover concurrent access to accumulated values.
	t.Run("concurrent runs aggregate without loss", func(t *testing.T) {
		for _, test := range []struct {
			name          string
			oneFilterEach bool
		}{
			{name: "several FileFilters", oneFilterEach: true},
			{name: "one FileFilter from several goroutines", oneFilterEach: false},
		} {
			t.Run(test.name, func(t *testing.T) {
				const concurrentRuns = 4
				recorder := newMetricsRecorder(t)

				filters := make([]*FileFilter, concurrentRuns)
				if test.oneFilterEach {
					for i := range filters {
						filters[i] = NewFileFilter(newRepo(t), &log.Logger, WithMetrics(recorder))
					}
				} else {
					shared := NewFileFilter(newRepo(t), &log.Logger, WithMetrics(recorder))
					for i := range filters {
						filters[i] = shared
					}
				}

				var wg sync.WaitGroup
				wg.Add(concurrentRuns)
				for _, fileFilter := range filters {
					go func() {
						defer wg.Done()
						drainFilteredFiles(t, fileFilter.GetFilteredFiles(fileFilter.GetAllFiles(), []string{"**/.git/**"}))
					}()
				}
				wg.Wait()

				variant := recordedMetrics(t, recorder)[metricVariantLegacy]
				// **/.git/** excludes none of newRepo's three files
				assert.Equal(t, concurrentRuns*3, variant.ints[metricFilterInputFileCount])
				assert.Equal(t, concurrentRuns*3, variant.ints[metricFilterOutputFileCount])
			})
		}
	})

	t.Run("without a recorder filtering is unaffected", func(t *testing.T) {
		root := newRepo(t)

		for _, fileFilter := range []*FileFilter{
			NewFileFilter(root, &log.Logger),
			NewFileFilter(root, &log.Logger, WithMetrics(nil)),
		} {
			assert.ElementsMatch(t, []string{
				filepath.Join(root, ".gitignore"),
				filepath.Join(root, "file.txt"),
			}, runFileFilter(t, fileFilter, ".gitignore"))
		}
	})

	t.Run("records metrics when no ignore file produces globs", func(t *testing.T) {
		recorder := newMetricsRecorder(t)
		config := newTestConfig(map[string]bool{FF_FILE_FILTER_METACHARACTER_FIX: true})
		root := t.TempDir()
		createFileInPath(t, filepath.Join(root, "file.txt"), []byte("x"))
		fileFilter := NewFileFilter(root, &log.Logger, WithConfig(config), WithMetrics(recorder))

		runFileFilter(t, fileFilter, ".gitignore")

		variant := recordedMetrics(t, recorder)[metriVariantMetacharFix]
		assert.Equal(t, 1, variant.ints[metricFilterOutputFileCount])
	})

	t.Run("keeps runs applying differing behavior apart", func(t *testing.T) {
		recorder := newMetricsRecorder(t)
		config := newTestConfig(map[string]bool{FF_FILE_FILTER_METACHARACTER_FIX: false})
		fileFilter := NewFileFilter(newRepo(t), &log.Logger, WithConfig(config), WithMetrics(recorder))

		rules, err := fileFilter.GetRules([]string{".gitignore"})
		require.NoError(t, err)
		config.Set(FF_FILE_FILTER_METACHARACTER_FIX, true)
		drainFilteredFiles(t, fileFilter.GetFilteredFiles(fileFilter.GetAllFiles(), rules))

		recorded := recordedMetrics(t, recorder)
		assert.ElementsMatch(t, []string{metricVariantLegacy, metriVariantMetacharFix},
			slices.Collect(maps.Keys(recorded)))

		legacy := recorded[metricVariantLegacy]
		assert.Contains(t, legacy.ints, metricRulesBuildDurationMs)
		assert.NotContains(t, legacy.ints, metricFilterInputFileCount)

		metacharFix := recorded[metriVariantMetacharFix]
		assert.Contains(t, metacharFix.ints, metricFilterInputFileCount)
		assert.NotContains(t, metacharFix.ints, metricRulesBuildDurationMs)
	})
}

// A glob ending in "/" names a folder, and keeps matching the files below it with git semantics on too.
// The expected kept files are the ones the flag-off matcher keeps for each glob.
func TestGetFilteredFiles_FolderOnlyGlobsKeepTheSameFilesWithGitSemantics(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"foo", "a/foo/c.js", "dist/b.js", "sub/dist/x.js", "keep.js", "node_modules/a.js", "sub/node_modules/b.js"} {
		createFileInPath(t, filepath.Join(root, p), []byte("x"))
	}
	rootGlob := filepath.ToSlash(root)
	for _, test := range []struct {
		glob string
		kept []string
	}{
		{glob: rootGlob + "/**/dist/", kept: []string{"a/foo/c.js", "foo", "keep.js", "node_modules/a.js", "sub/node_modules/b.js"}},
		{glob: "dist/", kept: []string{"a/foo/c.js", "foo", "keep.js", "node_modules/a.js", "sub/node_modules/b.js"}},
		{glob: "node_modules/", kept: []string{"a/foo/c.js", "dist/b.js", "foo", "keep.js", "sub/dist/x.js"}},
		{glob: rootGlob + "/**/foo/", kept: []string{"dist/b.js", "foo", "keep.js", "node_modules/a.js", "sub/dist/x.js", "sub/node_modules/b.js"}},
	} {
		for _, metacharFix := range []bool{false, true} {
			for _, gitSemantics := range []bool{false, true} {
				name := fmt.Sprintf("glob=%s metachar=%v git=%v", strings.ReplaceAll(test.glob, rootGlob, "<root>"), metacharFix, gitSemantics)
				t.Run(name, func(t *testing.T) {
					logger := log.Logger
					ff := NewFileFilter(root, &logger, WithConfig(newTestConfig(map[string]bool{
						FF_FILE_FILTER_METACHARACTER_FIX: metacharFix,
						FF_FILE_FILTER_GIT_SEMANTICS:     gitSemantics,
					})))
					var kept []string
					for f := range ff.GetFilteredFiles(ff.GetAllFiles(), []string{test.glob}) {
						rel, err := filepath.Rel(root, f)
						require.NoError(t, err)
						kept = append(kept, filepath.ToSlash(rel))
					}
					slices.Sort(kept)
					assert.Equal(t, test.kept, kept)
				})
			}
		}
	}
}

// rulesTreeFiles are the files of the tree the GetRules tests filter. Paths are relative to the tree root.
var rulesTreeFiles = []string{
	"node_modules/a.js", "dist/b.js", "x.log", "keep.log", "src/gen/c.js", "src/main.js", "src/sub/d.ts",
	"src/x.log", "foo/e.js", "foo/bar/f.js", "bar/foo", "docs/readme.md", "keep.txt",
}

const rulesTreeGitignore = "node_modules\ndist/\n*.log\n!keep.log\nsrc/gen\n"

// newRulesTree writes files under a new root, and gitignore as the .gitignore at the root.
func newRulesTree(t *testing.T, gitignore string, files []string) string {
	t.Helper()
	root := t.TempDir()
	for _, file := range files {
		createFileInPath(t, filepath.Join(root, file), []byte("x"))
	}
	createFileInPath(t, filepath.Join(root, ".gitignore"), []byte(gitignore))
	return root
}

// keptFiles returns the files of fw's root that GetFilteredFiles keeps for globs, relative to the root, sorted.
func keptFiles(t *testing.T, root string, fw *FileFilter, globs []string) []string {
	t.Helper()
	var kept []string
	for file := range fw.GetFilteredFiles(fw.GetAllFiles(), globs) {
		rel, err := filepath.Rel(root, file)
		require.NoError(t, err)
		kept = append(kept, filepath.ToSlash(rel))
	}
	slices.Sort(kept)
	return kept
}

// plainMatcherIgnores reports whether a plain gitignore matcher built from rules ignores rel the way git does:
// a file is ignored when it or one of its folders is ignored, as git does not enter an ignored folder.
func plainMatcherIgnores(t *testing.T, rules []string, root, rel string) bool {
	t.Helper()
	patterns := make([]gitignore.Pattern, 0, len(rules))
	for _, rule := range rules {
		patterns = append(patterns, gitignore.ParsePattern(rule, nil))
	}
	matcher := gitignore.NewMatcher(patterns)

	segments := strings.Split(strings.TrimPrefix(filepath.ToSlash(filepath.Join(root, rel)), "/"), "/")
	for i := 1; i <= len(segments); i++ {
		isDir := i < len(segments)
		if matcher.Match(segments[:i], isDir) {
			return true
		}
	}
	return false
}

func TestFileFilter_GetRules_flagOffGlobsAreReadableByPlainGitignoreMatcher(t *testing.T) {
	root := newRulesTree(t, rulesTreeGitignore, rulesTreeFiles)
	fw := NewFileFilter(root, &log.Logger, WithConfig(newTestConfig(map[string]bool{FF_GITIGNORE_RESPECT_TRACKED_FILES: false})))

	rules, err := fw.GetRules([]string{".gitignore"})
	require.NoError(t, err)
	for _, rule := range rules {
		assert.False(t, strings.HasPrefix(rule, "#"), "rule %q is not a plain glob", rule)
	}

	var ignored, kept []string
	for _, file := range rulesTreeFiles {
		if plainMatcherIgnores(t, rules, root, file) {
			ignored = append(ignored, file)
		} else {
			kept = append(kept, file)
		}
	}
	assert.ElementsMatch(t, []string{"node_modules/a.js", "dist/b.js", "x.log", "src/gen/c.js", "src/x.log"}, ignored)
	assert.ElementsMatch(t, []string{"keep.log", "src/main.js", "src/sub/d.ts", "foo/e.js", "foo/bar/f.js", "bar/foo", "docs/readme.md", "keep.txt"}, kept)
}

// GetRules output given to GetFilteredFiles of the same FileFilter keeps the same files as before.
func TestFileFilter_GetFilteredFiles_roundTripKeepsFilesOfGetRules(t *testing.T) {
	cases := []struct {
		name      string
		gitignore string
		expected  []string
		// expectedGitSemantics is set where git semantics change the result.
		expectedGitSemantics []string
	}{
		{
			name:      "excludes, a negation and a folder",
			gitignore: rulesTreeGitignore,
			expected:  []string{".gitignore", "bar/foo", "docs/readme.md", "foo/bar/f.js", "foo/e.js", "keep.log", "keep.txt", "src/main.js", "src/sub/d.ts"},
		},
		{
			name:      "ignore everything except a folder and its contents",
			gitignore: "*\n!src/\n!src/**\n",
			expected:  []string{"src/gen/c.js", "src/main.js", "src/sub/d.ts", "src/x.log"},
		},
		{
			name:      "name excluded everywhere, with a folder negation",
			gitignore: "foo\n!foo/\n",
			expected:  []string{".gitignore", "bar/foo", "dist/b.js", "docs/readme.md", "foo/bar/f.js", "foo/e.js", "keep.log", "keep.txt", "node_modules/a.js", "src/gen/c.js", "src/main.js", "src/sub/d.ts", "src/x.log", "x.log"},
			// git drops the file bar/foo, since !foo/ re-includes only folders
			expectedGitSemantics: []string{".gitignore", "dist/b.js", "docs/readme.md", "foo/bar/f.js", "foo/e.js", "keep.log", "keep.txt", "node_modules/a.js", "src/gen/c.js", "src/main.js", "src/sub/d.ts", "src/x.log", "x.log"},
		},
	}

	for _, tc := range cases {
		for name, option := range gitSemanticsStates() {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				root := newRulesTree(t, tc.gitignore, rulesTreeFiles)
				fw := NewFileFilter(root, &log.Logger, option)

				rules, err := fw.GetRules([]string{".gitignore"})
				require.NoError(t, err)

				expected := tc.expected
				if tc.expectedGitSemantics != nil && name == "git semantics on" {
					expected = tc.expectedGitSemantics
				}
				assert.Equal(t, expected, keptFiles(t, root, fw, rules))
			})
		}
	}
}

// A second FileFilter with git semantics on, which never saw the rules, keeps the files the producer keeps, and
// the files git keeps. The expected lists are written by hand and checked against git 2.47.
func TestFileFilter_GetFilteredFiles_freshFilterKeepsWhatGitKeeps(t *testing.T) {
	cases := []struct {
		name      string
		gitignore string
		files     []string
		expected  []string
	}{
		{
			name:      "name excluded, with a folder negation",
			gitignore: "foo\n!foo/\n",
			files:     []string{"foo/x", "foo/y/z"},
			expected:  []string{".gitignore", "foo/x", "foo/y/z"},
		},
		{
			name:      "folder excluded, a file in it negated",
			gitignore: "build\n!build/\n!build/out.js\n",
			files:     []string{"build/out.js", "build/b.js"},
			expected:  []string{".gitignore", "build/b.js", "build/out.js"},
		},
		{
			name:      "glob in a folder, the folder negated",
			gitignore: "src/*\n!src/lib/\n",
			files:     []string{"src/lib/a.js", "src/other.js"},
			expected:  []string{".gitignore", "src/lib/a.js"},
		},
		{
			name:      "everything excluded, a folder negated",
			gitignore: "*\n!src/\n",
			files:     []string{"src/main.js", "top.js"},
			expected:  nil,
		},
		{
			name:      "everything excluded, folders and one file negated",
			gitignore: "*\n!*/\n!keep.txt\n",
			files:     []string{"keep.txt", "sub/keep.txt", "other.txt", "sub/other.txt"},
			expected:  []string{"keep.txt", "sub/keep.txt"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := newRulesTree(t, tc.gitignore, tc.files)
			producer := NewFileFilter(root, &log.Logger, gitSemanticsOn())
			rules, err := producer.GetRules([]string{".gitignore"})
			require.NoError(t, err)

			assert.ElementsMatch(t, tc.expected, keptFiles(t, root, producer, rules), "producer")
			fresh := NewFileFilter(root, &log.Logger, gitSemanticsOn())
			assert.ElementsMatch(t, tc.expected, keptFiles(t, root, fresh, rules), "fresh filter")
		})
	}
}

// With git semantics a rule ending in "/" keeps its slash in the glob, which then matches folders only.
func TestParseIgnoreRuleToGlobs_folderOnlyRuleKeepsItsSlash(t *testing.T) {
	cases := []struct {
		name     string
		rule     string
		expected []string
	}{
		{name: "unanchored rule", rule: "foo/", expected: []string{"/tmp/test/**/foo/"}},
		{name: "anchored rule", rule: "/foo/", expected: []string{"/tmp/test/foo/"}},
		{name: "rule with an inner slash", rule: "a/b/", expected: []string{"/tmp/test/a/b/"}},
		{name: "negated rule", rule: "!foo/", expected: []string{"!/tmp/test/**/foo/"}},
		{name: "negated star rule", rule: "!*/", expected: []string{"!/tmp/test/**/*/"}},
		{name: "trailing space is trimmed first", rule: "foo/ ", expected: []string{"/tmp/test/**/foo/"}},
		{name: "space before the slash is part of the name", rule: "foo /", expected: []string{"/tmp/test/**/foo /"}},
		{name: "escaped space before the slash is part of the name", rule: `foo\ /`, expected: []string{"/tmp/test/**/foo[ ]/"}},
		{name: "rule without a slash is unchanged", rule: "foo", expected: []string{"/tmp/test/**/foo"}},
	}
	for _, tc := range cases {
		for _, metacharFix := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s metachar=%v", tc.name, metacharFix), func(t *testing.T) {
				assert.Equal(t, tc.expected, parseIgnoreRuleToGlobs(tc.rule, "/tmp/test", nil, metacharFix, true))
			})
		}
	}
}

// GetRules returns the folder-only glob with its slash, and a filter given that list matches folders only.
func TestFileFilter_GetRules_folderOnlyRuleKeepsItsSlash(t *testing.T) {
	root := newRulesTree(t, "foo/\n", nil)
	fw := NewFileFilter(root, &log.Logger, gitSemanticsOn())

	rules, err := fw.GetRules([]string{".gitignore"})

	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"**/.git/**", filepath.ToSlash(root) + "/**/foo/"}, rules)
}

// A name rule and a folder-only rule with the same name keep their own meanings, as they do in git.
func TestFileFilter_GetFilteredFiles_plainAndFolderOnlyRulesKeepTheirMeaning(t *testing.T) {
	files := []string{"foo", "bar/foo", "a/foo/c.js", "dist/b.js", "keep.log", "foo.tmp"}
	cases := []struct {
		name      string
		gitignore string
		expected  []string
	}{
		{name: "a name and a folder with that name", gitignore: "foo\nfoo/\n", expected: []string{".gitignore", "dist/b.js", "foo.tmp", "keep.log"}},
		{name: "a folder with that name only", gitignore: "foo/\n", expected: []string{".gitignore", "bar/foo", "dist/b.js", "foo", "foo.tmp", "keep.log"}},
		{name: "a name only", gitignore: "foo\n", expected: []string{".gitignore", "dist/b.js", "foo.tmp", "keep.log"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := newRulesTree(t, tc.gitignore, files)
			fw := NewFileFilter(root, &log.Logger, gitSemanticsOn())
			rules, err := fw.GetRules([]string{".gitignore"})
			require.NoError(t, err)

			assert.ElementsMatch(t, tc.expected, keptFiles(t, root, fw, rules))
		})
	}
}

// A double slash does not make a folder rule: git ignores nothing for "foo//", so the filter keeps the same files.
func TestFileFilter_GetFilteredFiles_doubleSlashRuleKeepsWhatGitKeeps(t *testing.T) {
	root := newRulesTree(t, "foo//\n", []string{"foo", "a/foo/c.js", "dist/b.js"})
	fw := NewFileFilter(root, &log.Logger, gitSemanticsOn())
	rules, err := fw.GetRules([]string{".gitignore"})
	require.NoError(t, err)

	assert.ElementsMatch(t, []string{".gitignore", "a/foo/c.js", "dist/b.js", "foo"}, keptFiles(t, root, fw, rules))
}

func TestFileFilter_GetFilteredFiles_secondGetRulesKeepsFilesOfFirst(t *testing.T) {
	for _, flag := range []bool{false, true} {
		t.Run(fmt.Sprintf("trackedFiles=%t", flag), func(t *testing.T) {
			root := newRulesTree(t, rulesTreeGitignore, rulesTreeFiles)
			require.NoError(t, os.WriteFile(filepath.Join(root, ".dcignore"), []byte("foo\nsrc/gen\n"), 0o600))
			config := newTestConfig(map[string]bool{FF_GITIGNORE_RESPECT_TRACKED_FILES: flag})

			alone := NewFileFilter(root, &log.Logger, WithConfig(config))
			aloneRules, err := alone.GetRules([]string{".gitignore"})
			require.NoError(t, err)
			want := keptFiles(t, root, alone, aloneRules)

			fw := NewFileFilter(root, &log.Logger, WithConfig(config))
			firstRules, err := fw.GetRules([]string{".gitignore"})
			require.NoError(t, err)
			_, err = fw.GetRules([]string{".dcignore"})
			require.NoError(t, err)

			assert.Equal(t, want, keptFiles(t, root, fw, firstRules))
		})
	}
}
