package utils

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// errWindowsPrivilegeNotHeld is ERROR_PRIVILEGE_NOT_HELD (1314), which os.Symlink returns on Windows
// without the symlink privilege. No POSIX errno has this value.
const errWindowsPrivilegeNotHeld = syscall.Errno(1314)

// currentImplementationName is the only implementation allowed to have known gaps: its
// failures on scenarios with currentIncorrect skip the scenario with the difference instead
// of failing the run, and a known gap that passes fails, so the marks stay true.
const currentImplementationName = "current"

// scenario is a small repository on disk plus the exact files a correct file filter returns.
type scenario struct {
	name string
	// files maps repo-relative slash paths to content.
	files map[string]string
	// links maps a symlink path to its target: relative to the link's folder, or absolute.
	links map[string]string
	// tracked lists paths added to the git index with `git add -f` before scanning.
	tracked []string
	// scanSubdir is the scan root relative to the repo root; "" means the repo root.
	scanSubdir string
	// want lists the expected files: sorted slash paths relative to the scan root, no ".git/" entries.
	want []string
	// wantWithoutGitSemantics, if set, is the exact result with FF_FILE_FILTER_GIT_SEMANTICS off,
	// where it differs from want.
	wantWithoutGitSemantics []string
	// currentIncorrect marks a known gap of today's implementation. Give the reason as a comment.
	currentIncorrect bool
	// gitDiffers means want intentionally differs from what git lists, so TestScenarioWantsMatchGit skips it.
	gitDiffers bool
	// worksWithMetacharacterFixAsWell runs the current implementation a second time with
	// FF_FILE_FILTER_METACHARACTER_FIX on, where it must be correct.
	worksWithMetacharacterFixAsWell bool
	// gitEnv is extra environment for git calls, e.g. GIT_CONFIG_GLOBAL=<file> for core.excludesFile.
	// It is also set while the implementation runs, so implementations that read git
	// configuration see what git sees.
	gitEnv []string
	// parentRules means the scan must also read rule files above the scan root.
	parentRules bool
	// ignoreLinkEntries drops the paths in links from both the result and want before comparing,
	// for scenarios that are not about whether link entries are listed.
	ignoreLinkEntries bool
	// why is one line shown in failure output.
	why string
	// setup runs after `git init` and before files are written, for repositories that cannot be
	// described by files alone (submodules).
	setup func(t *testing.T, repoRoot string)
	// skipReason, if set, skips the scenario for every implementation.
	skipReason string
}

type scenarioOptions struct {
	ReadParentRuleFiles bool
}

type scenarioImplementation struct {
	name string
	// sharesCurrentGaps exempts the implementation from the known gaps of today's implementation,
	// for variants that change how the filter runs but not what it matches.
	sharesCurrentGaps bool
	// withoutGitSemantics runs with FF_FILE_FILTER_GIT_SEMANTICS off, where scenarios with
	// wantWithoutGitSemantics expect that list.
	withoutGitSemantics bool
	// run returns the files that survive filtering, as absolute or scan-root-relative paths.
	// It takes testing.TB so the benchmark can run the same implementations.
	run func(tb testing.TB, scanRoot string, opts scenarioOptions) []string
}

var scenarioImplementations = []scenarioImplementation{currentImplementation, currentWithoutGitSemantics}

func TestScenarios(t *testing.T) {
	only := os.Getenv("SCENARIO_ONLY")
	scenarios := buildScenarios(t)
	if only != "" && !slices.ContainsFunc(scenarios, func(sc scenario) bool { return sc.name == only }) {
		t.Fatalf("SCENARIO_ONLY=%q matches no scenario", only)
	}

	for _, impl := range scenarioImplementations {
		t.Run(impl.name, func(t *testing.T) {
			for _, sc := range scenarios {
				if only != "" && sc.name != only {
					continue
				}
				t.Run(sc.name, func(t *testing.T) {
					checkScenario(t, impl, sc)
				})
			}
		})
	}
}

// TestScenarioWantsMatchGit keeps the hand-written want lists honest: git wins on any disagreement.
func TestScenarioWantsMatchGit(t *testing.T) {
	for _, sc := range slices.Concat(buildScenarios(t), ruleParsingCases()) {
		if sc.gitDiffers {
			continue
		}
		t.Run(sc.name, func(t *testing.T) {
			if sc.skipReason != "" {
				t.Skip(sc.skipReason)
			}

			scanRoot := buildScenarioRepo(t, sc)

			assertSamePaths(t, sc, "git", gitWant(t, sc, scanRoot), handWrittenWant(sc))
		})
	}
}

func TestRuleParsing(t *testing.T) {
	for _, impl := range scenarioImplementations {
		t.Run(impl.name, func(t *testing.T) {
			for _, row := range ruleParsingCases() {
				t.Run(row.name, func(t *testing.T) {
					checkScenario(t, impl, row)
				})

				if row.worksWithMetacharacterFixAsWell && impl.name == currentImplementationName {
					t.Run(row.name+" with metacharacter fix", func(t *testing.T) {
						checkScenario(t, currentWithMetacharacterFix, row)
					})
				}
			}
		})
	}
}

func ruleParsingCases() []scenario {
	specialCharacterRules := ruleLines(`app\[1\]/`, "a+b/", "(p)/", "{q}/", "c$d/")
	escapesWant := []string{".gitignore", "plain"}
	if runtime.GOOS == "windows" {
		// Windows drops the trailing space from the file name "trail ", so the rule `trail\ ` no longer matches it.
		escapesWant = append(escapesWant, "trail")
	}

	return []scenario{
		{
			name:  "Wildcard matches a folder",
			why:   "*.o ignores a folder named a.o and its contents",
			files: repoFiles(map[string]string{".gitignore": ruleLines("*.o")}, "a.o/x.txt", "b.o", "c.txt"),
			want:  []string{".gitignore", "c.txt"},
		},
		{
			name:  "Trailing spaces dropped and # comments",
			why:   "trailing spaces are dropped and a line starting with # is a comment",
			files: repoFiles(map[string]string{".gitignore": "ignoreme  \n#ignoreme2"}, "ignoreme", "ignoreme2", "#ignoreme2"),
			want:  []string{"#ignoreme2", ".gitignore", "ignoreme2"},
		},
		{
			name:  "Escapes of hash, bang and space",
			why:   `\#, \! and an escaped trailing space match literal names`,
			files: repoFiles(map[string]string{".gitignore": ruleLines(`\#hash`, `\!bang`, `trail\ `)}, "#hash", "!bang", "trail ", "plain"),
			want:  escapesWant,
		},
		{
			name:  "CRLF line endings",
			why:   "a rule file saved with CRLF line endings parses like one with LF",
			files: repoFiles(map[string]string{".gitignore": "a.txt\r\nb/\r\n"}, "a.txt", "b/x", "c.txt"),
			want:  []string{".gitignore", "c.txt"},
		},
		{
			name:             "Special characters in folder names",
			why:              "rules naming folders with regex metacharacters must still match them",
			currentIncorrect: true, // folders with + or ( ) in their names are not matched
			files: repoFiles(map[string]string{".gitignore": specialCharacterRules},
				"app[1]/x.js", "a+b/y.js", "(p)/z.js", "{q}/w.js", "c$d/v.js", "ok.js"),
			want:                            []string{".gitignore", "ok.js"},
			worksWithMetacharacterFixAsWell: true,
		},
		{
			name:                            "Anchoring of rules with an inner slash",
			why:                             "a rule with a slash inside matches relative to its rule file's folder only",
			worksWithMetacharacterFixAsWell: true,
			files: repoFiles(map[string]string{".gitignore": ruleLines("doc/frotz", "a/**/b.txt", "foo/**")},
				"doc/frotz", "a/doc/frotz", "a/b.txt", "a/x/b.txt", "a/x/y/b.txt", "c/a/b.txt", "bar/foo/a", "q/foo"),
			want:                    []string{".gitignore", "a/doc/frotz", "bar/foo/a", "c/a/b.txt", "q/foo"},
			wantWithoutGitSemantics: []string{".gitignore"},
		},
		{
			name:                            "Leading dot segment excludes the top-level folder",
			why:                             "./foo is the same rule as foo in the rule folder, so it excludes foo and what is below it",
			worksWithMetacharacterFixAsWell: true,
			files:                           repoFiles(map[string]string{".gitignore": ruleLines("./foo")}, "foo/a.js", "src/a.js"),
			want:                            []string{".gitignore", "src/a.js"},
			// git ignores such a rule. Snyk keeps "./" paths working (decision 2026-12-10, option B).
			gitDiffers: true,
		},
		{
			name:                            "Anchoring in a nested rule file",
			why:                             "a rule with a slash inside is relative to the folder of the rule file that names it",
			worksWithMetacharacterFixAsWell: true,
			files:                           repoFiles(map[string]string{"sub/.gitignore": ruleLines("doc/frotz")}, "sub/doc/frotz", "sub/a/doc/frotz", "doc/frotz"),
			want:                            []string{"doc/frotz", "sub/.gitignore", "sub/a/doc/frotz"},
			wantWithoutGitSemantics:         []string{"doc/frotz", "sub/.gitignore"},
		},
		{
			name:                            "Dot-dot rule in a nested rule file matches nothing",
			why:                             "a dot-dot segment in a rule matches nothing, as in git, so it cannot reach a sibling folder",
			worksWithMetacharacterFixAsWell: true,
			files:                           repoFiles(map[string]string{"sub/.gitignore": ruleLines("../other/x")}, "other/x", "sub/x"),
			want:                            []string{"other/x", "sub/.gitignore", "sub/x"},
		},
		{
			name:                            "Anchoring in .snyk and .dcignore",
			why:                             "an inner-slash path in .snyk or .dcignore is relative to the folder of that file, as in .gitignore",
			gitDiffers:                      true, // special .dcignore and .snyk handling
			worksWithMetacharacterFixAsWell: true,
			files:                           repoFiles(map[string]string{".snyk": "exclude:\n  global:\n    - src/generated/**\n", ".dcignore": ruleLines("doc/frotz")}, "src/generated/g.js", "packages/x/src/generated/g.js", "doc/frotz", "packages/x/doc/frotz"),
			want:                            []string{".dcignore", ".snyk", "packages/x/doc/frotz", "packages/x/src/generated/g.js"},
			wantWithoutGitSemantics:         []string{".dcignore", ".snyk"},
		},
	}
}

// buildScenarios takes t so scenarios that need folders outside the repo can create them with
// cleanup.
func buildScenarios(t *testing.T) []scenario {
	t.Helper()

	scenarios := []scenario{
		// Section 1: handled correctly by today's implementation.
		{
			name: "nested-scope-sibling",
			files: repoFiles(map[string]string{"dirA/.gitignore": ruleLines("*.something")},
				"dirA/a.something", "dirB/b.something", "c.something"),
			want: []string{"c.something", "dirA/.gitignore", "dirB/b.something"},
			why:  "a rule file applies to its own folder and below, never to siblings",
		},
		{
			name: "child-negation-overrides-parent",
			files: repoFiles(map[string]string{".gitignore": ruleLines("*.log"), "dirA/.gitignore": ruleLines("!keep.log")},
				"dirA/keep.log", "dirA/other.log", "root.log", "dirB/keep.log"),
			want: []string{".gitignore", "dirA/.gitignore", "dirA/keep.log"},
			why:  "a deeper negation re-includes what a parent rule ignored, only below the deeper rule file",
		},
		{
			name:  "last-line-wins",
			files: repoFiles(map[string]string{".gitignore": ruleLines("!a.txt", "*.txt")}, "a.txt", "b.txt"),
			want:  []string{".gitignore"},
			why:   "within one rule file the later line overrides the earlier one",
		},
		{
			name: "anchored-vs-floating",
			files: repoFiles(map[string]string{".gitignore": ruleLines("/foo", "bar")},
				"foo", "dirA/foo", "bar", "dirA/bar", "dirA/sub/bar"),
			want: []string{".gitignore", "dirA/foo"},
			why:  "a leading slash anchors to the rule file's folder, a bare name matches at any depth",
		},
		{
			name:  "contents-glob-then-reinclude",
			files: repoFiles(map[string]string{".gitignore": ruleLines("X/**", "!X/keep")}, "X/keep", "X/other"),
			want:  []string{".gitignore", "X/keep"},
			why:   "X/** ignores the contents of X but not X itself, so the later negation works",
		},
		{
			name:  "contents-glob-then-reinclude-crlf",
			files: repoFiles(map[string]string{".gitignore": "vendor/**\r\n!vendor/keep.js\r\n"}, "vendor/keep.js", "vendor/other.js"),
			want:  []string{".gitignore", "vendor/keep.js"},
			why:   "a CRLF line ending is not part of the rule",
		},
		{
			name:  "contents-glob-then-reinclude-trailing-space",
			files: repoFiles(map[string]string{".gitignore": "vendor/**  \n!vendor/keep.js\n"}, "vendor/keep.js", "vendor/other.js"),
			want:  []string{".gitignore", "vendor/keep.js"},
			why:   "unescaped trailing spaces are not part of the rule",
		},
		symlinkNeverFollowedScenario("no-rule", "",
			[]string{"real-dir/some-file.txt"}),
		symlinkNeverFollowedScenario("rule-on-real-file", ruleLines("real-dir/some-file.txt"),
			[]string{".gitignore"}),
		symlinkNeverFollowedScenario("rule-through-symlink-path", ruleLines("symlink-to-real-dir/some-file.txt"),
			[]string{".gitignore", "real-dir/some-file.txt"}),
		symlinkNeverFollowedScenario("rule-on-symlink-name", ruleLines("symlink-to-real-dir"),
			[]string{".gitignore", "real-dir/some-file.txt"}),
		symlinkNeverFollowedScenario("ignore-real-negate-through-symlink",
			ruleLines("real-dir/some-file.txt", "!symlink-to-real-dir/some-file.txt"),
			[]string{".gitignore"}),
		{
			name:              "symlinked-rule-file-read",
			gitDiffers:        true, // git does not read a .gitignore that is a symlink
			files:             repoFiles(map[string]string{"shared/ignore": "dist/\n"}, "pkg/dist/big.js", "pkg/keep.js"),
			links:             map[string]string{"pkg/.gitignore": "../shared/ignore"},
			want:              []string{"pkg/keep.js", "shared/ignore"},
			ignoreLinkEntries: true,
			why:               "a rule file that is a symlink is read, so the rules it names apply",
		},
		{
			name:    "tracked-file-in-ignored-dir",
			files:   repoFiles(map[string]string{".gitignore": ruleLines("vendor/")}, "vendor/lib.go", "vendor/untracked.go", "main.go"),
			tracked: []string{"vendor/lib.go"},
			want:    []string{".gitignore", "main.go", "vendor/lib.go"},
			why:     "a tracked file is kept even inside an ignored folder, its untracked sibling is not",
		},
		{
			name:       "dcignore-folder-only-rule-excludes-tracked-file",
			gitDiffers: true, // special .dcignore handling, and git keeps the tracked file
			files:      repoFiles(map[string]string{".gitignore": ruleLines("*.log"), ".dcignore": ruleLines("foo/")}, "foo/a.js", "bar.js"),
			tracked:    []string{"foo/a.js"},
			want:       []string{".dcignore", ".gitignore", "bar.js"},
			why:        "a folder-only .dcignore rule excludes a tracked file inside that folder",
		},
		{
			name:  "folder-only-rule-with-space-before-slash",
			files: repoFiles(map[string]string{".gitignore": ruleLines("foo /")}, "foo/x", "foo /y"),
			want:  []string{".gitignore", "foo/x"},
			why:   "git names the folder \"foo \", so the folder foo stays and the folder with the space goes",
		},
		{
			name:       "snyk-dcignore-exclude-tracked-file",
			gitDiffers: true, // special .dcignore and .snyk handling
			files: repoFiles(map[string]string{
				".dcignore": ruleLines("secrets/"),
				".snyk":     "exclude:\n  global:\n    - private/\n",
			}, "secrets/key.pem", "private/token.txt", "src/main.go"),
			tracked: []string{"secrets/key.pem", "private/token.txt", "src/main.go"},
			want:    []string{".dcignore", ".snyk", "src/main.go"},
			why:     ".dcignore and .snyk exclusions also apply to tracked files",
		},
		{
			name:       "nested-snyk-dcignore-scope",
			gitDiffers: true, // special .dcignore and .snyk handling
			files: repoFiles(map[string]string{
				"dirA/.dcignore": ruleLines("*.tmp"),
				"dirC/.snyk":     "exclude:\n  global:\n    - gen/\n",
			}, "dirA/a.tmp", "dirA/a.txt", "dirB/b.tmp", "dirC/gen/g.txt", "dirC/keep.txt", "dirD/gen/g.txt"),
			want: []string{"dirA/.dcignore", "dirA/a.txt", "dirB/b.tmp", "dirC/.snyk", "dirC/keep.txt", "dirD/gen/g.txt"},
			why:  "a .dcignore or .snyk applies to its own folder only",
		},
		{
			name:       "snyk-dcignore-in-ignored-dir-excludes-tracked",
			gitDiffers: true, // special .dcignore and .snyk handling
			files: repoFiles(map[string]string{".gitignore": ruleLines("vendor/"), "vendor/.dcignore": ruleLines("*.log")},
				"vendor/other.log", "vendor/keep.txt", "vendor/untracked.txt"),
			tracked: []string{"vendor/other.log", "vendor/keep.txt"},
			want:    []string{".gitignore", "vendor/keep.txt"},
			why:     "a .dcignore inside a git-ignored folder still excludes the tracked files there",
		},
		{
			name:       "submodule-is-plain-folder",
			gitDiffers: true,
			setup:      addSubmodule,
			files:      repoFiles(nil, "libs/x/extra-untracked.txt", "top.txt"),
			want:       []string{".gitmodules", "libs/x/extra-untracked.txt", "libs/x/inner.txt", "top.txt"},
			why:        "a submodule is walked like any folder; git itself would list only libs/x",
		},
		{
			name:       "negation-within-dcignore-and-snyk",
			gitDiffers: true, // special .dcignore and .snyk handling
			files: repoFiles(map[string]string{
				"dcignore/.dcignore":   ruleLines("*.tmp", "!keep.tmp"),
				"snyk/.snyk":           "exclude:\n  global:\n    - \"*.tmp\"\n    - \"!keep.tmp\"\n",
				"nested/.dcignore":     ruleLines("*.log"),
				"nested/sub/.dcignore": ruleLines("!keep.log"),
			}, "dcignore/keep.tmp", "dcignore/drop.tmp", "snyk/keep.tmp", "snyk/drop.tmp", "nested/top.log", "nested/sub/keep.log", "nested/sub/other.log"),
			want: []string{"dcignore/.dcignore", "dcignore/keep.tmp", "nested/.dcignore", "nested/sub/.dcignore", "nested/sub/keep.log", "snyk/.snyk", "snyk/keep.tmp"},
			why:  "a ! rule re-includes what an earlier rule in the same .dcignore or .snyk excluded, and a deeper .dcignore overrides a shallower one",
		},
		{
			name:       "rule-file-kinds-override-by-order",
			gitDiffers: true, // special .dcignore and .snyk handling
			files: repoFiles(map[string]string{
				".dcignore":     ruleLines("*.pem"),
				".gitignore":    ruleLines("*.log", "!important.pem"),
				"sub/.dcignore": ruleLines("!keep.log"),
				"vault/.snyk":   "exclude:\n  global:\n    - \"*.pem\"\n",
			}, "important.pem", "other.pem", "root.log", "sub/keep.log", "sub/other.log", "vault/important.pem", "tracked.pem"),
			tracked: []string{"tracked.pem"},
			want:    []string{".dcignore", ".gitignore", "important.pem", "sub/.dcignore", "sub/keep.log", "vault/.snyk"},
			why:     "for untracked files the rule found last wins, and .dcignore and .snyk always drop tracked files",
		},
		{
			name: "snyk-reincludes-gitignored-folder",
			files: repoFiles(map[string]string{
				".gitignore": ruleLines("gen/", "gen2/"),
				".snyk":      "exclude:\n  global:\n    - \"!gen/\"\n    - \"!gen2\"\n",
			}, "src/something.go.tmpl", "gen/something.go", "gen2/other.go"),
			want:       []string{".gitignore", ".snyk", "gen/something.go", "gen2/other.go", "src/something.go.tmpl"},
			gitDiffers: true, // special .dcignore and .snyk handling
			why:        "a ! in a .snyk exclude list re-includes a folder that .gitignore excludes, which is how generated code that is not committed is scanned",
		},
		symlinkEntriesListedScenario(t),
		{
			name: "never-include-git-dir-despite-negation",
			// No git templates and the files ref format, so the .git folder content does not depend on the installed git.
			gitEnv:                  []string{"GIT_TEMPLATE_DIR=", "GIT_DEFAULT_REF_FORMAT=files"},
			wantWithoutGitSemantics: []string{".git/HEAD", ".git/config", ".gitignore", "keep.txt"},
			files:                   repoFiles(map[string]string{".gitignore": ruleLines("!.git/", "!.git/**")}, "keep.txt"),
			want:                    []string{".gitignore", "keep.txt"},
			why:                     "a negation cannot re-include anything under .git/",
		},
		{
			name:                    "reinclude-in-excluded-dir-gitignore",
			wantWithoutGitSemantics: []string{".gitignore", "node_modules/pkg/README.md", "node_modules/pkg/webpack.config.js", "src/a.js", "webpack.config.js"},
			files: repoFiles(map[string]string{".gitignore": ruleLines("node_modules/", "!*.config.js", "!README.md")},
				"node_modules/pkg/webpack.config.js", "node_modules/pkg/README.md", "node_modules/pkg/index.js", "webpack.config.js", "src/a.js"),
			want: []string{".gitignore", "src/a.js", "webpack.config.js"},
			why:  "a file cannot be re-included once its parent folder is excluded",
		},
		{
			name:                    "reinclude-in-excluded-dir-dcignore",
			wantWithoutGitSemantics: []string{".gitignore", "main.go", "vendor/new.txt"},
			gitDiffers:              true,
			files: repoFiles(map[string]string{".gitignore": ruleLines("vendor/"), "vendor/.dcignore": ruleLines("!new.txt")},
				"vendor/new.txt", "main.go"),
			want: []string{".gitignore", "main.go"},
			why:  "a .dcignore negation inside an excluded folder cannot re-include a file there",
		},

		// Section 1b: a negation re-includes only the path it names, as git does. Today's implementation
		// keeps every file under a folder that a negation names.
		{
			name:                    "negation-names-folder-only",
			files:                   repoFiles(map[string]string{".gitignore": ruleLines("*", "!src/")}, "src/a.js", "top.js"),
			want:                    nil,
			wantWithoutGitSemantics: []string{"src/a.js"},
			why:                     "!src/ re-includes the folder src, not the files inside it",
		},
		{
			name:  "negation-folder-then-contents",
			files: repoFiles(map[string]string{".gitignore": ruleLines("*", "!src/", "!src/**")}, "src/a.js", "src/sub/b.js", "top.js"),
			want:  []string{"src/a.js", "src/sub/b.js"},
			why:   "a later negation of the contents re-includes the files below the folder",
		},
		{
			name:                    "negation-folder-then-extension",
			files:                   repoFiles(map[string]string{".gitignore": ruleLines("*", "!src/", "!*.js")}, "src/a.js", "src/sub/b.js", "top.js"),
			want:                    []string{"src/a.js", "top.js"},
			wantWithoutGitSemantics: []string{"src/a.js", "src/sub/b.js", "top.js"},
			why:                     "src/sub stays excluded by *, so git never looks inside it for !*.js",
		},
		{
			name:                    "globstar-rule-with-trailing-slash",
			files:                   repoFiles(map[string]string{".gitignore": ruleLines("foo/**/")}, "q/foo", "foo/a", "foo/sub/b.js"),
			want:                    []string{".gitignore", "foo/a", "q/foo"},
			wantWithoutGitSemantics: []string{".gitignore", "q/foo"},
			why:                     "the trailing slash makes foo/** match folders only, so folders inside foo are excluded and the file foo/a is kept",
		},
		{
			name:                    "negation-without-slash",
			files:                   repoFiles(map[string]string{".gitignore": ruleLines("*", "!src")}, "src/a.js", "top.js"),
			want:                    nil,
			wantWithoutGitSemantics: []string{"src/a.js"},
			why:                     "!src re-includes the folder src, so the files inside it are still ignored by *",
		},
		{
			name:  "rule-then-folder-negation",
			files: repoFiles(map[string]string{".gitignore": ruleLines("foo", "!foo/")}, "foo/x", "other/foo/y", "bar"),
			want:  []string{".gitignore", "bar", "foo/x", "other/foo/y"},
			why:   "!foo/ re-includes the folder foo, so the files in it are no longer excluded by foo",
		},
		{
			name:  "negation-of-folder-and-file",
			files: repoFiles(map[string]string{".gitignore": ruleLines("build", "!build/", "!build/out.js")}, "build/out.js", "build/x.js"),
			want:  []string{".gitignore", "build/out.js", "build/x.js"},
			why:   "!build/ re-includes the folder, and the rule for build/out.js is the last one that names it",
		},
		{
			name:  "star-then-folder-negation",
			files: repoFiles(map[string]string{".gitignore": ruleLines("src/*", "!src/lib/")}, "src/a.js", "src/lib/b.js", "src/lib/c/d.js"),
			want:  []string{".gitignore", "src/lib/b.js", "src/lib/c/d.js"},
			why:   "!src/lib/ re-includes the folder lib, and its contents are not named by src/*",
		},
		{
			name:                    "contents-negation-inside-excluded-folder",
			files:                   repoFiles(map[string]string{".gitignore": ruleLines("foo/", "!foo/**")}, "foo/x", "foo/s/y"),
			want:                    []string{".gitignore"},
			wantWithoutGitSemantics: []string{".gitignore", "foo/s/y", "foo/x"},
			why:                     "foo/ excludes the folder, so !foo/** cannot re-include anything inside it",
		},
		{
			name:                    "negation-tracked-file",
			files:                   repoFiles(map[string]string{".gitignore": ruleLines("*", "!src/")}, "src/a.js", "src/b.js"),
			tracked:                 []string{"src/a.js"},
			want:                    []string{"src/a.js"},
			wantWithoutGitSemantics: []string{"src/a.js", "src/b.js"},
			why:                     "a tracked file is kept, and the untracked sibling is not re-included by !src/",
		},
		{
			name:                    "negation-in-dcignore",
			gitDiffers:              true, // special .dcignore handling
			files:                   repoFiles(map[string]string{".dcignore": ruleLines("*", "!src/")}, "src/a.js", "top.js"),
			want:                    nil,
			wantWithoutGitSemantics: []string{"src/a.js"},
			why:                     "a .dcignore negation of a folder re-includes the folder only, the same as in .gitignore",
		},

		// Section 2: known gaps of today's implementation.
		{
			name:                    "dir-only-rule-file-named-like-rule",
			files:                   repoFiles(map[string]string{".gitignore": ruleLines("foo/")}, "foo", "sub/foo/x", "other/foo"),
			want:                    []string{".gitignore", "foo", "other/foo"},
			wantWithoutGitSemantics: []string{".gitignore"},
			why:                     "a rule ending in a slash matches folders only, never a file of that name",
		},
		{
			name:  "dir-only-rule-allowlist",
			files: repoFiles(map[string]string{".gitignore": ruleLines("*", "!*/", "!keep.txt")}, "keep.txt", "sub/keep.txt", "sub/other.txt", "other.txt"),
			// No git templates and the files ref format, so the .git folder content does not depend on the installed git.
			gitEnv:                  []string{"GIT_TEMPLATE_DIR=", "GIT_DEFAULT_REF_FORMAT=files"},
			want:                    []string{"keep.txt", "sub/keep.txt"},
			wantWithoutGitSemantics: []string{".git/HEAD", ".git/config", ".gitignore", "keep.txt", "other.txt", "sub/keep.txt", "sub/other.txt"},
			why:                     "!*/ re-includes folders only, so only keep.txt files are sent",
		},
		{
			name: "never-include-git-dir",
			// No git templates and the files ref format, so the .git folder content does not depend on the installed git.
			gitEnv:                  []string{"GIT_TEMPLATE_DIR=", "GIT_DEFAULT_REF_FORMAT=files"},
			files:                   repoFiles(map[string]string{".gitignore": ruleLines("*", "!*/", "!keep.txt")}, "keep.txt", "other.txt"),
			want:                    []string{"keep.txt"},
			wantWithoutGitSemantics: []string{".git/HEAD", ".git/config", ".gitignore", "keep.txt", "other.txt"},
			why:                     "nothing under .git/ is returned, whatever the other rules say",
		},
		{
			name:                    "dir-only-rule-then-folder-negation",
			files:                   repoFiles(map[string]string{".gitignore": ruleLines("*/", "!src/")}, "src/a.js", "top.js"),
			want:                    []string{".gitignore", "src/a.js", "top.js"},
			wantWithoutGitSemantics: []string{"src/a.js"},
			why:                     "*/ excludes folders only, and !src/ re-includes the folder src, so src/a.js is kept",
		},
		{
			name: "allowlist-nested-negation",
			// No git templates and the files ref format, so the .git folder content does not depend on the installed git.
			gitEnv:                  []string{"GIT_TEMPLATE_DIR=", "GIT_DEFAULT_REF_FORMAT=files"},
			files:                   repoFiles(map[string]string{".gitignore": ruleLines("*", "!*/", "!a/keep")}, "a/keep", "a/other", "b/x", "top.txt"),
			want:                    []string{"a/keep"},
			wantWithoutGitSemantics: []string{".git/HEAD", ".git/config", ".gitignore", "a/keep", "a/other", "b/x", "top.txt"},
			why:                     "!*/ re-includes folders only, and !a/keep re-includes the one file it names",
		},
		{
			name:  "folder-only-rule-with-trailing-space",
			files: repoFiles(map[string]string{".gitignore": "foo/ \n"}, "foo", "other/foo", "sub/foo/x"),
			want:  []string{".gitignore", "foo", "other/foo"},
			why:   "git drops the trailing space, so foo/ matches folders named foo and keeps the file foo",
		},
		{
			name:             "unreadable-entry-is-not-silent",
			gitDiffers:       true,
			currentIncorrect: true, // the walk silently drops the files after a folder it cannot read
			setup:            unreadableFolder,
			files:            repoFiles(map[string]string{"zz/.gitignore": ruleLines("*.log")}, "a.txt", "zz/keep.txt", "zz/skip.log"),
			want:             []string{"a.txt", "zz/.gitignore", "zz/keep.txt"},
			why:              "a folder the walk cannot read must not silently drop the files after it",
		},
		{
			name: "parent-gitignore-above-scan-root",
			// Not settled: the Snyk Code docs say files are filtered "in the Project directory and not above", so it is open
			// whether rule files above the scan root should be read like Git does. Do not read parentRules, or git's behavior, as a requirement.
			currentIncorrect: true, // rule files above the scan root are not read
			files: repoFiles(map[string]string{".gitignore": ruleLines("node_modules/", "*.log")},
				"packages/a/node_modules/dep.js", "packages/a/a.log", "packages/a/src/b.go"),
			scanSubdir:  "packages/a",
			want:        []string{"src/b.go"},
			parentRules: true,
			why:         "rule files above the scan root still apply",
		},
		{
			name:       "case-insensitive-matching",
			skipReason: "depends on the file system: git matches rule case only where core.ignorecase is set (macOS and Windows defaults), so there is no single expected list",
		},
		{
			name:             "git-info-exclude-file",
			currentIncorrect: true, // .git/info/exclude is not read
			files:            repoFiles(map[string]string{".git/info/exclude": ruleLines("secret.txt")}, "secret.txt", "ok.txt"),
			want:             []string{"ok.txt"},
			why:              ".git/info/exclude patterns apply",
		},
		globalExcludesFileScenario(t),
		{
			name:             "scan-root-path-with-metacharacters",
			currentIncorrect: true, // regex metacharacters in the scan root path void its rules
			files: repoFiles(map[string]string{"a+b(c)/.gitignore": ruleLines("*.log")},
				"a+b(c)/x.log", "a+b(c)/keep.txt"),
			scanSubdir: "a+b(c)",
			want:       []string{".gitignore", "keep.txt"},
			why:        "a scan folder whose absolute path contains + ( ) must not void its rules",
		},
	}

	return scenarios
}

func symlinkNeverFollowedScenario(variant string, gitignore string, want []string) scenario {
	rules := map[string]string{}
	if gitignore != "" {
		rules[".gitignore"] = gitignore
	}

	return scenario{
		name:              "symlinks-never-followed-" + variant,
		files:             repoFiles(rules, "real-dir/some-file.txt"),
		links:             map[string]string{"symlink-to-real-dir": "real-dir"},
		want:              want,
		ignoreLinkEntries: true,
		why:               "a rule written through a symlink path matches nothing and the walk never enters the link",
	}
}

func symlinkEntriesListedScenario(t *testing.T) scenario {
	t.Helper()

	outside := newScenarioTempDir(t, "scenario-outside")
	writeScenarioFile(t, filepath.Join(outside, "vuln.js"), "x")

	return scenario{
		name:  "symlink-entries-listed",
		files: repoFiles(nil, "real.js", "real-dir/file.js"),
		links: map[string]string{
			"linked_vuln.js": filepath.Join(outside, "vuln.js"),
			"inside-link.js": "real.js",
			"linked-dir":     "real-dir",
		},
		want: []string{"inside-link.js", "linked-dir", "linked_vuln.js", "real-dir/file.js", "real.js"},
		why:  "a symlink is listed as an entry but not followed: files below a linked folder are not listed",
	}
}

func globalExcludesFileScenario(t *testing.T) scenario {
	t.Helper()

	dir := newScenarioTempDir(t, "scenario-global")
	excludes := filepath.Join(dir, "global_ignore")
	config := filepath.Join(dir, "gitconfig")
	writeScenarioFile(t, excludes, ".DS_Store\n")
	// Git reads backslashes in config values as escapes, so a Windows path needs forward slashes.
	writeScenarioFile(t, config, "[core]\n\texcludesFile = "+filepath.ToSlash(excludes)+"\n")

	return scenario{
		name:             "global-excludes-file",
		currentIncorrect: true, // core.excludesFile is not read
		files:            repoFiles(nil, ".DS_Store", "ok.txt"),
		gitEnv:           []string{"GIT_CONFIG_GLOBAL=" + config},
		want:             []string{"ok.txt"},
		why:              "core.excludesFile patterns apply",
	}
}

func addSubmodule(t *testing.T, repoRoot string) {
	t.Helper()

	inner := newScenarioTempDir(t, "scenario-inner")
	runScenarioGit(t, inner, nil, "init", "-q")
	writeScenarioFile(t, filepath.Join(inner, "inner.txt"), "x")
	runScenarioGit(t, inner, nil, "add", "inner.txt")
	runScenarioGit(t, inner, nil, "-c", "user.name=x", "-c", "user.email=x@example.com", "commit", "-q", "-m", "inner")
	// protocol.file.allow: git refuses local-path submodule clones by default.
	runScenarioGit(t, repoRoot, nil, "-c", "protocol.file.allow=always", "submodule", "add", "-q", inner, "libs/x")
}

// unreadableFolder makes a folder the walk cannot read. It sorts before zz/, so a walk that
// stops at the error misses the files in zz/.
func unreadableFolder(t *testing.T, repoRoot string) {
	t.Helper()

	if runtime.GOOS == "windows" {
		t.Skip("chmod cannot make a folder unreadable on Windows")
	}

	locked := filepath.Join(repoRoot, "locked")
	writeScenarioFile(t, filepath.Join(locked, "hidden.txt"), "x")
	require.NoError(t, os.Chmod(locked, 0o000))
	t.Cleanup(func() {
		if err := os.Chmod(locked, 0o755); err != nil {
			t.Errorf("restoring the mode of %s: %v", locked, err)
		}
	})

	// Root ignores mode bits, so the folder stays readable and the walk cannot fail.
	if _, err := os.ReadDir(locked); err == nil {
		t.Skip("the folder stays readable after chmod 000, so permissions are not enforced here (running as root?)")
	}
}

// repoFiles builds a files map from rule files with content plus plain files with filler content.
func repoFiles(contentFiles map[string]string, plainPaths ...string) map[string]string {
	files := make(map[string]string, len(contentFiles)+len(plainPaths))
	maps.Copy(files, contentFiles)
	for _, p := range plainPaths {
		files[p] = "x"
	}
	return files
}

func ruleLines(lines ...string) string {
	return strings.Join(lines, "\n") + "\n"
}

func handWrittenWant(sc scenario) []string {
	want := slices.Clone(sc.want)
	slices.Sort(want)

	return dropLinkEntriesIfRequested(sc, want)
}

func gitWant(tb testing.TB, sc scenario, scanRoot string) []string {
	tb.Helper()

	output := runScenarioGit(tb, scanRoot, sc.gitEnv, "ls-files", "-z", "--cached", "--others", "--exclude-standard")

	var listed []string
	for _, p := range strings.Split(output, "\x00") {
		if p != "" {
			listed = append(listed, p)
		}
	}
	slices.Sort(listed)

	return dropLinkEntriesIfRequested(sc, slices.Compact(listed))
}

// checkScenario builds the scenario repo, runs the implementation and compares the result.
func checkScenario(t *testing.T, impl scenarioImplementation, sc scenario) {
	t.Helper()

	if sc.skipReason != "" {
		t.Skip(sc.skipReason)
	}

	scanRoot := buildScenarioRepo(t, sc)
	if impl.withoutGitSemantics && sc.wantWithoutGitSemantics != nil {
		sc.want = sc.wantWithoutGitSemantics
	}
	want := handWrittenWant(sc)

	for _, entry := range scenarioGitEnv(sc.gitEnv) {
		key, value, _ := strings.Cut(entry, "=")
		t.Setenv(key, value)
	}
	got := impl.run(t, scanRoot, scenarioOptions{ReadParentRuleFiles: sc.parentRules})
	got = dropLinkEntriesIfRequested(sc, normalizeScenarioResult(t, scanRoot, got))

	knownGap := (impl.name == currentImplementationName || impl.sharesCurrentGaps) && sc.currentIncorrect
	missing, unexpected := diffPaths(want, got)
	switch {
	case len(missing) == 0 && len(unexpected) == 0 && knownGap:
		t.Errorf("UNEXPECTED PASS %s/%s: marked as a known gap but the result is correct, remove currentIncorrect", impl.name, sc.name)
	case len(missing) == 0 && len(unexpected) == 0:
	case knownGap:
		t.Skipf("KNOWN GAP %s/%s: %s", impl.name, sc.name, formatPathDiff(sc, missing, unexpected))
	default:
		t.Error(formatPathDiff(sc, missing, unexpected))
	}
}

func assertSamePaths(t *testing.T, sc scenario, expectedLabel string, expected, actual []string) {
	t.Helper()

	missing, unexpected := diffPaths(expected, actual)
	if len(missing) != 0 || len(unexpected) != 0 {
		t.Errorf("want list differs from %s; %s", expectedLabel, formatPathDiff(sc, missing, unexpected))
	}
}

// buildScenarioRepo creates the scenario on disk and returns the scan root.
func buildScenarioRepo(t *testing.T, sc scenario) string {
	t.Helper()

	// Not t.TempDir(): its path embeds the subtest name, and + ( ) in an absolute path void
	// today's unescaped glob translation, which would silently disable the scenario's rules.
	repoRoot := newScenarioTempDir(t, "scenario")

	runScenarioGit(t, repoRoot, sc.gitEnv, "init", "-q")
	if sc.setup != nil {
		sc.setup(t, repoRoot)
	}

	for relPath, content := range sc.files {
		writeScenarioFile(t, filepath.Join(repoRoot, filepath.FromSlash(relPath)), content)
	}
	for linkPath, target := range sc.links {
		fullPath := filepath.Join(repoRoot, filepath.FromSlash(linkPath))
		require.NoError(t, os.MkdirAll(filepath.Dir(fullPath), 0o755))
		if err := os.Symlink(target, fullPath); err != nil {
			if errors.Is(err, errWindowsPrivilegeNotHeld) {
				t.Skip("creating symlinks on Windows needs Developer Mode or administrator rights")
			}
			require.NoError(t, err)
		}
	}
	if len(sc.tracked) > 0 {
		runScenarioGit(t, repoRoot, sc.gitEnv, append([]string{"add", "-f", "--"}, sc.tracked...)...)
	}

	return filepath.Join(repoRoot, filepath.FromSlash(sc.scanSubdir))
}

func newScenarioTempDir(tb testing.TB, prefix string) string {
	tb.Helper()

	dir, err := os.MkdirTemp("", prefix)
	require.NoError(tb, err)
	tb.Cleanup(func() { _ = os.RemoveAll(dir) })

	return dir
}

func writeScenarioFile(tb testing.TB, fullPath, content string) {
	tb.Helper()

	require.NoError(tb, os.MkdirAll(filepath.Dir(fullPath), 0o755))
	require.NoError(tb, os.WriteFile(fullPath, []byte(content), 0o644))
}

// scenarioGitEnv isolates git from the machine's configuration; gitEnv entries win because the
// last value of a repeated variable is the one the child process sees.
func scenarioGitEnv(gitEnv []string) []string {
	return append([]string{"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1"}, gitEnv...)
}

func runScenarioGit(tb testing.TB, dir string, gitEnv []string, args ...string) string {
	tb.Helper()

	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), scenarioGitEnv(gitEnv)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	require.NoError(tb, cmd.Run(), "git %v\n%s", args, stderr.String())

	return stdout.String()
}

// normalizeScenarioResult turns an implementation's paths into sorted slash paths relative to
// the scan root. Duplicates are kept: returning a file twice is a bug worth seeing.
func normalizeScenarioResult(tb testing.TB, scanRoot string, paths []string) []string {
	tb.Helper()

	// A scan root under a symlinked temp folder (macOS /var) may come back resolved.
	resolvedRoot, err := filepath.EvalSymlinks(scanRoot)
	require.NoError(tb, err)

	normalized := make([]string, 0, len(paths))
	for _, p := range paths {
		if filepath.IsAbs(p) {
			rel, err := filepath.Rel(scanRoot, p)
			require.NoError(tb, err)
			if strings.HasPrefix(rel, "..") {
				rel, err = filepath.Rel(resolvedRoot, p)
				require.NoError(tb, err)
			}
			p = rel
		}
		normalized = append(normalized, filepath.ToSlash(p))
	}
	slices.Sort(normalized)

	return normalized
}

func dropLinkEntriesIfRequested(sc scenario, paths []string) []string {
	if !sc.ignoreLinkEntries {
		return paths
	}

	linkPaths := map[string]bool{}
	for linkPath := range sc.links {
		relToScanRoot := linkPath
		if sc.scanSubdir != "" {
			var underScanRoot bool
			relToScanRoot, underScanRoot = strings.CutPrefix(linkPath, sc.scanSubdir+"/")
			if !underScanRoot {
				continue
			}
		}
		linkPaths[relToScanRoot] = true
	}

	return slices.DeleteFunc(slices.Clone(paths), func(p string) bool { return linkPaths[p] })
}

// diffPaths compares as multisets, so a duplicated result is reported as unexpected.
func diffPaths(want, got []string) (missing, unexpected []string) {
	remaining := map[string]int{}
	for _, p := range want {
		remaining[p]++
	}
	for _, p := range got {
		if remaining[p] > 0 {
			remaining[p]--
			continue
		}
		unexpected = append(unexpected, p)
	}
	for _, p := range want {
		if remaining[p] > 0 {
			remaining[p]--
			missing = append(missing, p)
		}
	}

	return missing, unexpected
}

func formatPathDiff(sc scenario, missing, unexpected []string) string {
	return sc.name + ": " + sc.why +
		"\n  missing (expected, not returned): " + strings.Join(missing, ", ") +
		"\n  unexpected (returned, not expected): " + strings.Join(unexpected, ", ")
}
