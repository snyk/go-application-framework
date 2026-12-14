package utils

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/go-git/go-git/v5"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var differentialRuleFiles = []string{".gitignore", ".dcignore", ".snyk"}

var differentialFlagCombinations = []struct {
	name  string
	flags map[string]bool
}{
	{name: "tracked=false,metachar=false,git=true", flags: map[string]bool{FF_GITIGNORE_RESPECT_TRACKED_FILES: false, FF_FILE_FILTER_METACHARACTER_FIX: false, FF_FILE_FILTER_GIT_SEMANTICS: true}},
	{name: "tracked=false,metachar=false,git=false", flags: map[string]bool{FF_GITIGNORE_RESPECT_TRACKED_FILES: false, FF_FILE_FILTER_METACHARACTER_FIX: false, FF_FILE_FILTER_GIT_SEMANTICS: false}},
	{name: "tracked=false,metachar=true,git=true", flags: map[string]bool{FF_GITIGNORE_RESPECT_TRACKED_FILES: false, FF_FILE_FILTER_METACHARACTER_FIX: true, FF_FILE_FILTER_GIT_SEMANTICS: true}},
	{name: "tracked=false,metachar=true,git=false", flags: map[string]bool{FF_GITIGNORE_RESPECT_TRACKED_FILES: false, FF_FILE_FILTER_METACHARACTER_FIX: true, FF_FILE_FILTER_GIT_SEMANTICS: false}},
	{name: "tracked=true,metachar=false,git=true", flags: map[string]bool{FF_GITIGNORE_RESPECT_TRACKED_FILES: true, FF_FILE_FILTER_METACHARACTER_FIX: false, FF_FILE_FILTER_GIT_SEMANTICS: true}},
	{name: "tracked=true,metachar=false,git=false", flags: map[string]bool{FF_GITIGNORE_RESPECT_TRACKED_FILES: true, FF_FILE_FILTER_METACHARACTER_FIX: false, FF_FILE_FILTER_GIT_SEMANTICS: false}},
	{name: "tracked=true,metachar=true,git=true", flags: map[string]bool{FF_GITIGNORE_RESPECT_TRACKED_FILES: true, FF_FILE_FILTER_METACHARACTER_FIX: true, FF_FILE_FILTER_GIT_SEMANTICS: true}},
	{name: "tracked=true,metachar=true,git=false", flags: map[string]bool{FF_GITIGNORE_RESPECT_TRACKED_FILES: true, FF_FILE_FILTER_METACHARACTER_FIX: true, FF_FILE_FILTER_GIT_SEMANTICS: false}},
}

// assertMatchesReference compares GetFilteredFiles(GetAllFiles(), extraRules + GetRules()) with the reference predicate.
func assertMatchesReference(t *testing.T, root string, flags map[string]bool, extraRules ...string) {
	t.Helper()

	fileFilter := NewFileFilter(root, &log.Logger, WithConfig(newTestConfig(flags)))
	rules, err := fileFilter.GetRules(differentialRuleFiles)
	require.NoError(t, err)
	// Hand-written marked rules go through the same store GetRules uses, as a producer's output would.
	globs := slices.Concat(fileFilter.marks.stripAndRecord(extraRules), rules)
	files := drainFilteredFiles(t, fileFilter.GetAllFiles())

	assert.ElementsMatch(t, fileFilter.referenceFilteredFiles(files, globs), drainFilteredFiles(t, fileFilter.GetFilteredFiles(filesChannel(files), globs)))
}

func skipWithoutPermissions(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("file permissions are not enforced")
	}
}

func lockPath(t *testing.T, path string, restoreMode os.FileMode) {
	t.Helper()
	require.NoError(t, os.Chmod(path, 0o000))
	t.Cleanup(func() { assert.NoError(t, os.Chmod(path, restoreMode)) })
}

func TestGetFilteredFiles_MatchesReference(t *testing.T) {
	cases := []struct {
		name       string
		files      map[string]string
		tracked    []string
		extraRules []string
		setup      func(t *testing.T, root string)
	}{
		{
			name: "negation in parent folder",
			files: map[string]string{
				".gitignore":               "node_modules/\n!node_modules/pkg/keep.js\n",
				"node_modules/pkg/keep.js": "x",
				"node_modules/pkg/drop.js": "x",
				"src/a.js":                 "x",
			},
		},
		{
			name: "top-level negation",
			files: map[string]string{
				".gitignore":                         "node_modules/\n*.log\n!*.config.js\n!important.log\n",
				"node_modules/pkg/webpack.config.js": "x",
				"node_modules/pkg/index.js":          "x",
				"important.log":                      "x",
				"other.log":                          "x",
				"src/a.js":                           "x",
			},
		},
		{
			name: "nested .gitignore negation inside ignored folder",
			files: map[string]string{
				".gitignore":                  "node_modules/\n",
				"node_modules/pkg/.gitignore": "!keep.js\n",
				"node_modules/pkg/keep.js":    "x",
				"node_modules/pkg/drop.js":    "x",
				"src/a.js":                    "x",
			},
		},
		{
			name: "nested .dcignore negation inside ignored folder",
			files: map[string]string{
				".gitignore":           "vendor/\n",
				"vendor/lib/.dcignore": "*.tmp\n!keep.js\n",
				"vendor/lib/keep.js":   "x",
				"vendor/lib/a.tmp":     "x",
				"vendor/lib/other.js":  "x",
			},
		},
		{
			name: "nested .snyk inside ignored folder",
			files: map[string]string{
				".gitignore":  "build/\n",
				"build/.snyk": "exclude:\n  global:\n    - \"*.gen\"\n",
				"build/a.gen": "x",
				"build/b.js":  "x",
				"main.go":     "x",
			},
		},
		{
			name: "deep ignored folder with nested negation two levels down",
			files: map[string]string{
				".gitignore":          "dist/\n",
				"dist/a/b/.gitignore": "!keep.map\n",
				"dist/a/b/keep.map":   "x",
				"dist/a/b/c.js":       "x",
				"dist/x.js":           "x",
			},
		},
		{
			name: "folder-only rule and a file named like it",
			files: map[string]string{
				".gitignore": "foo/\n",
				"foo":        "x",
				"other/foo":  "x",
				"sub/foo/x":  "x",
			},
		},
		{
			name: "folder-only rule and a tracked file named like it",
			files: map[string]string{
				".gitignore": "foo/\n",
				"foo":        "x",
				"sub/foo/x":  "x",
			},
			tracked: []string{"foo"},
		},
		{
			name: "folder allowlist keeps only the files a negation names",
			files: map[string]string{
				".gitignore":    "*\n!*/\n!keep.txt\n",
				"keep.txt":      "x",
				"sub/keep.txt":  "x",
				"sub/other.txt": "x",
				"other.txt":     "x",
			},
		},
		{
			name: "folder-only rule then folder negation",
			files: map[string]string{
				".gitignore": "*/\n!src/\n",
				"src/a.js":   "x",
				"top.js":     "x",
			},
		},
		{
			name: "contents glob then re-include",
			files: map[string]string{
				".gitignore":  "X/**\n!X/keep\n",
				"X/keep":      "x",
				"X/drop.txt":  "x",
				"src/main.go": "x",
			},
		},
		{
			name: "negation re-including the folder itself",
			files: map[string]string{
				".gitignore":        "node_modules/\n!node_modules/\n",
				"node_modules/a.js": "x",
				"src/a.js":          "x",
			},
		},
		{
			name: "negation re-including a folder inside an excluded folder",
			files: map[string]string{
				".gitignore":             "dist/\n!node_modules/\n",
				"dist/node_modules/a.js": "x",
				"src/a.js":               "x",
			},
		},
		{
			name: "negation from a folder whose name has regex metacharacters",
			files: map[string]string{
				".gitignore":      "ab/\n",
				"a(b)/.gitignore": "!x.js\n",
				"ab/x.js":         "x",
				"ab/y.js":         "x",
				"a(b)/z.js":       "x",
			},
		},
		{
			name: "extra rules from the caller",
			files: map[string]string{
				".gitignore":               "!node_modules/keep.js\n",
				"node_modules/keep.js":     "x",
				"node_modules/pkg/drop.js": "x",
				"src/a.js":                 "x",
			},
			extraRules: []string{"**/node_modules/**"},
		},
		{
			name: "tracked files in ignored folder",
			files: map[string]string{
				".gitignore":          "vendor/\n",
				"vendor/.dcignore":    "*.log\n",
				"vendor/lib.go":       "x",
				"vendor/other.log":    "x",
				"vendor/untracked.go": "x",
			},
			tracked: []string{"vendor/lib.go", "vendor/other.log", ".gitignore"},
		},
		{
			name: "newline in a file name inside an ignored folder",
			files: map[string]string{
				".gitignore":        "node_modules/\n",
				"node_modules/c.js": "x",
			},
			setup: func(t *testing.T, root string) {
				t.Helper()
				if runtime.GOOS == "windows" {
					t.Skip("file names cannot contain a newline")
				}
				createFileInPath(t, filepath.Join(root, "node_modules", "a\nb.js"), []byte("x"))
			},
		},
		{
			name: "unreadable folder inside an ignored folder",
			files: map[string]string{
				".gitignore":         "node_modules/\n",
				"node_modules/ok.js": "x",
				"src/a.js":           "x",
			},
			setup: func(t *testing.T, root string) {
				t.Helper()
				skipWithoutPermissions(t)
				locked := filepath.Join(root, "node_modules", "locked")
				require.NoError(t, os.Mkdir(locked, 0o755))
				lockPath(t, locked, 0o755)
			},
		},
		{
			name: "unreadable top-level folder before nested rules",
			files: map[string]string{
				"z/.gitignore": "token.txt\n",
				"z/token.txt":  "x",
				"z/code.ts":    "x",
			},
			setup: func(t *testing.T, root string) {
				t.Helper()
				skipWithoutPermissions(t)
				locked := filepath.Join(root, "a-locked")
				require.NoError(t, os.Mkdir(locked, 0o755))
				lockPath(t, locked, 0o755)
			},
		},
	}

	for _, tc := range cases {
		for _, combination := range differentialFlagCombinations {
			t.Run(tc.name+"/"+combination.name, func(t *testing.T) {
				root := t.TempDir()
				for path, content := range tc.files {
					createFileInPath(t, filepath.Join(root, path), []byte(content))
				}
				if len(tc.tracked) > 0 {
					repo, err := git.PlainInit(root, false)
					require.NoError(t, err)
					worktree, err := repo.Worktree()
					require.NoError(t, err)
					for _, tracked := range tc.tracked {
						_, err = worktree.Add(tracked)
						require.NoError(t, err)
					}
				}
				if tc.setup != nil {
					tc.setup(t, root)
				}

				assertMatchesReference(t, root, combination.flags, tc.extraRules...)
			})
		}
	}
}

const (
	reducedRandomTreeCount = 25
	fullRandomTreeCount    = 150
)

// randomTreeCount is lower under the race detector and -short because matching every file against
// compiled gitignore regexes is much slower there. Run without -race and -short for the full depth.
func randomTreeCount() uint64 {
	if raceEnabled || testing.Short() {
		return reducedRandomTreeCount
	}
	return fullRandomTreeCount
}

func TestGetFilteredFiles_MatchesReferenceOnRandomTrees(t *testing.T) {
	t.Parallel()
	folderNames := []string{"node_modules", "dist", "src", "a", "X", "keep", "a(b)", "ab"}
	fileNames := []string{"a.js", "keep.js", "b.log", "c.tmp", "keep", "x.config.js"}
	ruleLines := []string{"node_modules/", "dist/", "*.log", "!keep.js", "!*.log", "X/**", "!X/keep", "!node_modules/", "/a", "!keep", "**/dist/**", "*.tmp", "!a/keep.js", "ab/", "!src", "src/*", "!a/", "keep/", "!*/", "a.js/"}

	// every tree has its own seed, so a failing tree can be rebuilt from its index
	randomTree := func(seed uint64) map[string]string {
		rng := rand.New(rand.NewPCG(seed, 2))
		files := map[string]string{}
		var addFolder func(dir string, depth int)
		addFolder = func(dir string, depth int) {
			if depth > 3 {
				return
			}
			for range rng.IntN(3) + 1 {
				folder := filepath.Join(dir, folderNames[rng.IntN(len(folderNames))])
				if _, isFile := files[folder]; isFile {
					continue
				}
				for range rng.IntN(4) + 1 {
					files[filepath.Join(folder, fileNames[rng.IntN(len(fileNames))])] = "x"
				}
				if rng.Float64() < 0.3 {
					ruleFile := ".gitignore"
					if rng.Float64() < 0.5 {
						ruleFile = ".dcignore"
					}
					lines := make([]string, rng.IntN(4)+1)
					for i := range lines {
						lines[i] = ruleLines[rng.IntN(len(ruleLines))]
					}
					files[filepath.Join(folder, ruleFile)] = strings.Join(lines, "\n") + "\n"
				}
				addFolder(folder, depth+1)
			}
		}
		addFolder("", 0)
		return files
	}

	for seed := range randomTreeCount() {
		files := randomTree(seed)
		t.Run(fmt.Sprintf("tree=%d", seed), func(t *testing.T) {
			t.Parallel()
			// the filter only reads the tree, so all flag combinations share it
			root := t.TempDir()
			for path, content := range files {
				if isFolderIn(files, path) {
					continue
				}
				createFileInPath(t, filepath.Join(root, path), []byte(content))
			}
			t.Cleanup(func() {
				if t.Failed() {
					t.Logf("seed %d, tree: %q", seed, files)
				}
			})

			for _, combination := range differentialFlagCombinations {
				t.Run(combination.name, func(t *testing.T) {
					assertMatchesReference(t, root, combination.flags)
				})
			}
		})
	}
}

// TestGetFilteredFiles_MatchesReferenceForArbitraryInput feeds inputs that GetAllFiles never produces:
// single files, paths that are not clean, paths outside the root, missing files and rules that do not
// come from GetRules.
func TestGetFilteredFiles_MatchesReferenceForArbitraryInput(t *testing.T) {
	fileMap := map[string]string{
		".gitignore":                         "node_modules/\n*.log\n!*.config.js\n!important.log\n",
		"node_modules/pkg/.gitignore":        "!index.js\n",
		"node_modules/pkg/webpack.config.js": "x",
		"node_modules/pkg/index.js":          "x",
		"important.log":                      "x",
		"other.log":                          "x",
		"src/a.js":                           "x",
	}
	handWrittenRules := []string{"**/node_modules/**", "!**/index.js", "**/*.log"}
	sep := string(filepath.Separator)

	for _, combination := range differentialFlagCombinations {
		t.Run(combination.name, func(t *testing.T) {
			root := t.TempDir()
			for path, content := range fileMap {
				createFileInPath(t, filepath.Join(root, path), []byte(content))
			}

			for _, scan := range []struct {
				name   string
				root   string
				inputs []string
			}{
				{name: "absolute root", root: root, inputs: []string{
					root + sep + "src" + sep + ".." + sep + "node_modules" + sep + "pkg" + sep + "index.js",
					root + sep + "node_modules" + sep + ".." + sep + "src" + sep + "a.js",
					root + sep + "node_modules" + sep + sep + "pkg" + sep + "webpack.config.js",
					filepath.Join(root, "missing", "node_modules", "gone.config.js"),
					filepath.Join(filepath.Dir(root), "outside", "node_modules", "x.config.js"),
				}},
				{name: "relative root", root: ".", inputs: []string{
					filepath.Join("node_modules", "pkg", "index.js"),
					"." + sep + filepath.Join("node_modules", "pkg", "webpack.config.js"),
					filepath.Join("src", "a.js"),
					"other.log",
				}},
			} {
				t.Run(scan.name, func(t *testing.T) {
					t.Chdir(root)
					fileFilter := NewFileFilter(scan.root, &log.Logger, WithConfig(newTestConfig(combination.flags)))
					rules, err := fileFilter.GetRules(differentialRuleFiles)
					require.NoError(t, err)
					inputs := append(drainFilteredFiles(t, fileFilter.GetAllFiles()), scan.inputs...)

					for _, globs := range [][]string{rules, handWrittenRules} {
						assert.ElementsMatch(t, fileFilter.referenceFilteredFiles(inputs, globs),
							drainFilteredFiles(t, fileFilter.GetFilteredFiles(filesChannel(inputs), globs)), "all inputs at once, rules %q", globs)
						for _, input := range inputs {
							assert.ElementsMatch(t, fileFilter.referenceFilteredFiles([]string{input}, globs),
								drainFilteredFiles(t, fileFilter.GetFilteredFiles(filesChannel([]string{input}), globs)), "single input %q, rules %q", input, globs)
						}
					}
				})
			}
		})
	}
}

// isFolderIn reports whether a random tree also uses path as a folder.
func isFolderIn(files map[string]string, path string) bool {
	prefix := path + string(filepath.Separator)
	for other := range files {
		if strings.HasPrefix(other, prefix) {
			return true
		}
	}
	return false
}

func TestCompileRuleMatcher_detectsNegationsLikeTheLibrary(t *testing.T) {
	for _, test := range []struct {
		line    string
		negated bool
	}{
		{line: "!a", negated: true},
		{line: " !a", negated: true},
		{line: "!a\r", negated: true},
		{line: "#!a", negated: false},
		{line: "!#a", negated: true},
		{line: `\!a`, negated: false},
		{line: "a!", negated: false},
		{line: gitIgnoreGlobPrefix + "!a", negated: false},
		{line: "#exact:!a", negated: true},
		{line: "#exact:a", negated: false},
		{line: "#folder:!a", negated: true},
		{line: "#folder:a", negated: false},
		{line: gitIgnoreGlobPrefix + "#folder:!a", negated: false},
		{line: gitIgnoreGlobPrefix + "#exact:!a", negated: false},
	} {
		t.Run(fmt.Sprintf("%q", test.line), func(t *testing.T) {
			assert.Equal(t, test.negated, compileRuleMatcher([]string{test.line}).negations != nil)
		})
	}
}

// keptPaths returns the slash-separated paths under root that the filter keeps for rules, with the flags set.
func keptPaths(t *testing.T, root string, flags map[string]bool, rules []string) []string {
	t.Helper()
	fileFilter := NewFileFilter(root, &log.Logger, WithConfig(newTestConfig(flags)))
	files := drainFilteredFiles(t, fileFilter.GetAllFiles())
	kept := drainFilteredFiles(t, fileFilter.GetFilteredFiles(filesChannel(files), fileFilter.marks.stripAndRecord(rules)))
	var relative []string
	for _, file := range kept {
		rel, err := filepath.Rel(root, file)
		require.NoError(t, err)
		relative = append(relative, filepath.ToSlash(rel))
	}
	return relative
}

// TestGetFilteredFiles_MatchesReferenceForMarkedGlobs uses hand-written #exact: and #folder: globs. Each case checks
// the differential result under every flag combination, then the kept paths under the case's own flags.
func TestGetFilteredFiles_MatchesReferenceForMarkedGlobs(t *testing.T) {
	flagsOff := map[string]bool{FF_GITIGNORE_RESPECT_TRACKED_FILES: false, FF_FILE_FILTER_METACHARACTER_FIX: false, FF_FILE_FILTER_GIT_SEMANTICS: false}
	flagsGitOn := map[string]bool{FF_GITIGNORE_RESPECT_TRACKED_FILES: false, FF_FILE_FILTER_METACHARACTER_FIX: false, FF_FILE_FILTER_GIT_SEMANTICS: true}

	cases := []struct {
		name  string
		paths []string
		rules []string
		flags map[string]bool
		want  []string
	}{
		{
			name:  "exact globs with the flag off keep files below an exact folder",
			paths: []string{"foo", "a/foo/c.js", "foo2/d.js", "src/x.js", "build/out.js", "build/sub/y.js"},
			rules: []string{"#exact:foo", "#exact:build", "#exact:!build/sub"},
			flags: flagsOff,
			want:  []string{"a/foo/c.js", "foo2/d.js", "src/x.js", "build/out.js", "build/sub/y.js"},
		},
		{
			name:  "folder globs with the flag off keep every file",
			paths: []string{"foo", "a/foo/c.js", "build/out.js", "build/sub/y.js", "src/x.js"},
			rules: []string{"#folder:foo", "#folder:build", "#folder:!build/sub"},
			flags: flagsOff,
			want:  []string{"foo", "a/foo/c.js", "build/out.js", "build/sub/y.js", "src/x.js"},
		},
		{
			name:  "folder globs with git semantics drop the folders and keep a file named foo",
			paths: []string{"foo", "a/foo/c.js", "build/out.js", "build/sub/y.js", "src/x.js"},
			rules: []string{"#folder:foo", "#folder:build", "#folder:!build/sub"},
			flags: flagsGitOn,
			want:  []string{"foo", "src/x.js"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for _, path := range tc.paths {
				createFileInPath(t, filepath.Join(root, path), []byte("x"))
			}

			for _, combination := range differentialFlagCombinations {
				t.Run(combination.name, func(t *testing.T) {
					assertMatchesReference(t, root, combination.flags, tc.rules...)
				})
			}

			assert.ElementsMatch(t, tc.want, keptPaths(t, root, tc.flags, tc.rules))
		})
	}
}
