package utils

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/go-git/go-git/v5"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func requireSymlinkCatalogError(t *testing.T, err error, path string) {
	t.Helper()
	var catalogErr snyk_errors.Error
	require.ErrorAs(t, err, &catalogErr)
	assert.Equal(t, "SNYK-CLI-0010", catalogErr.ErrorCode)
	assert.Equal(t, path, catalogErr.Meta["path"])
	assert.Equal(t, path+" is a symbolic link. Snyk does not follow symbolic links; pass the real path instead.", catalogErr.Detail)
	var symlinkErr *symlinkError
	require.ErrorAs(t, err, &symlinkErr)
	assert.Equal(t, path, symlinkErr.Path)
}

var singleFileRuleFiles = []string{".gitignore", ".snyk"}

func singleFileTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		createFileInPath(t, filepath.Join(root, filepath.FromSlash(name)), []byte(content))
	}
	return root
}

func singleFileFilter(projectRoot string, options ...FileFilterOption) *FileFilter {
	return singleFileFilterLogging(projectRoot, &log.Logger, options...)
}

func singleFileFilterLogging(projectRoot string, logger *zerolog.Logger, options ...FileFilterOption) *FileFilter {
	sections := WithDotSnykSections([]DotSnykExcludeSectionName{DotSnykExcludeGlobal, DotSnykExcludeSecrets})
	return NewFileFilter(projectRoot, logger, append(options, sections)...)
}

func requireAllowed(t *testing.T, want bool, file string, options ...FileFilterOption) {
	t.Helper()
	requireAllowedLogging(t, want, "", file, &log.Logger, options...)
}

func requireAllowedLogging(t *testing.T, want bool, projectRoot, file string, logger *zerolog.Logger, options ...FileFilterOption) {
	t.Helper()
	allowed, err := singleFileFilterLogging(projectRoot, logger, options...).IsFileAllowed(file, singleFileRuleFiles, nil)
	require.NoError(t, err)
	assert.Equal(t, want, allowed, file)
}

func requireAllowedIn(t *testing.T, projectRoot, file string) {
	t.Helper()
	allowed, err := singleFileFilter(projectRoot).IsFileAllowed(file, singleFileRuleFiles, nil)
	require.NoError(t, err)
	assert.True(t, allowed, file)
}

func TestIsFileAllowed(t *testing.T) {
	const excludeSecret, excludeAnywhere = "exclude:\n  global:\n    - secret.txt\n", "exclude:\n  global:\n    - '**/secret.txt'\n"
	tests := []struct {
		name  string
		files map[string]string
		input string
		want  bool
	}{
		{"gitignored file at root", map[string]string{".gitignore": ".env\n", ".env": "x"}, ".env", false},
		{"non-ignored file at root", map[string]string{".gitignore": ".env\n", "main.go": "x"}, "main.go", true},
		{"gitignored file in subdirectory", map[string]string{".git/HEAD": "x", ".gitignore": ".env\n", "sub/.env": "x"}, "sub/.env", false},
		{"non-ignored file in subdirectory", map[string]string{".git/HEAD": "x", ".gitignore": ".env\n", "sub/config.go": "x"}, "sub/config.go", true},
		{"wildcard pattern", map[string]string{".gitignore": "*.key\n", "server.key": "x"}, "server.key", false},
		{"root rule applies through an empty nested gitignore", map[string]string{".git/HEAD": "x", ".gitignore": ".env\n", "sub/.gitignore": "", "sub/.env": "x"}, "sub/.env", false},
		{"nested negation overrides the parent rule", map[string]string{".git/HEAD": "x", ".gitignore": "*.env\n", "sub/.gitignore": "!keep.env\n", "sub/keep.env": "x"}, "sub/keep.env", true},
		{"rule of a sibling directory does not apply", map[string]string{"other/.gitignore": "main.go\n", "sub/main.go": "x"}, "sub/main.go", true},
		{"rule anchored in a nested directory does not escape it", map[string]string{".git/HEAD": "x", "sub/.gitignore": "/main.go\n", "sub/deeper/main.go": "x"}, "sub/deeper/main.go", true},
		{"ignore files above the repository root do not apply", map[string]string{".gitignore": "main.go\n", "repo/.git/HEAD": "x", "repo/.gitignore": "*.log\n", "repo/sub/main.go": "x"}, "repo/sub/main.go", true},
		{"nested git repository bounds rules from outer repository", map[string]string{"outer/.git/HEAD": "x", "outer/.gitignore": "*.go\n", "outer/sub/.git/HEAD": "x", "outer/sub/main.go": "x"}, "outer/sub/main.go", true},
		{"rule file that is a directory is skipped", map[string]string{".snyk/x": "x", "a.txt": "x"}, "a.txt", true},
		{"files under .git", map[string]string{".git/config": "x"}, ".git/config", false},
		{"without a git repository rule files above the file's folder do not apply", map[string]string{".gitignore": "*.log\n", "a/b/c/debug.log": "x"}, "a/b/c/debug.log", true},
		{"root dotsnyk does not apply without a git repository or project root", map[string]string{".snyk": excludeAnywhere, "a/b/c/secret.txt": "x"}, "a/b/c/secret.txt", true},
		{"root dotsnyk applies through a nested gitignore", map[string]string{".git/HEAD": "x", ".snyk": excludeAnywhere, "a/b/.gitignore": "*.log\n", "a/b/secret.txt": "x"}, "a/b/secret.txt", false},
		{"nested dotsnyk is relative to its directory", map[string]string{"sub/.snyk": excludeSecret, "sub/secret.txt": "x"}, "sub/secret.txt", false},
		{"nested dotsnyk does not apply outside its directory", map[string]string{"sub/.snyk": excludeSecret, "secret.txt": "x"}, "secret.txt", true},
		{"root dotsnyk applies without other ignore files", map[string]string{".git/HEAD": "x", ".snyk": excludeAnywhere, "a/b/c/secret.txt": "x"}, "a/b/c/secret.txt", false},
		{"dotsnyk global exclude", map[string]string{".snyk": excludeSecret, "secret.txt": "x"}, "secret.txt", false},
		{"file in no ignore list", map[string]string{".gitignore": ".env\n", ".snyk": excludeSecret, "ok.txt": "x"}, "ok.txt", true},
		{"dotsnyk secrets section", map[string]string{".git/HEAD": "x", ".snyk": "exclude:\n  secrets:\n    - 'fixtures/**'\n", "fixtures/key.txt": "x"}, "fixtures/key.txt", false},
		{"dotsnyk code section is not requested", map[string]string{".snyk": "exclude:\n  code:\n    - 'c.txt'\n", "c.txt": "x"}, "c.txt", true},
		{"expired dotsnyk exclude", map[string]string{".snyk": "exclude:\n  global:\n    - old.txt:\n        expires: 2000-01-01\n", "old.txt": "x"}, "old.txt", true},
		{"unexpired dotsnyk exclude", map[string]string{".snyk": "exclude:\n  global:\n    - new.txt:\n        expires: 2999-01-01\n", "new.txt": "x"}, "new.txt", false},
	}
	for name, option := range gitSemanticsStates() {
		t.Run(name, func(t *testing.T) {
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					requireAllowed(t, tt.want, filepath.Join(singleFileTree(t, tt.files), filepath.FromSlash(tt.input)), option)
				})
			}
		})
	}
}

func TestIsFileAllowed_ProjectRoot(t *testing.T) {
	const excludeAnywhere = "exclude:\n  global:\n    - '**/secret.txt'\n"
	tests := []struct {
		name  string
		files map[string]string
		input string
		want  bool
	}{
		{"project root dotsnyk applies without a git repository", map[string]string{"proj/.snyk": excludeAnywhere, "proj/a/b/secret.txt": "x"}, "proj/a/b/secret.txt", false},
		{"project root gitignore applies through a nested gitignore", map[string]string{"proj/.gitignore": "*.log\n", "proj/a/.gitignore": "*.tmp\n", "proj/a/debug.log": "x"}, "proj/a/debug.log", false},
		{"rules above the project root do not apply", map[string]string{".snyk": excludeAnywhere, ".gitignore": "*.txt\n", "proj/a/secret.txt": "x"}, "proj/a/secret.txt", true},
		{"rules above the project root do not apply inside a repository", map[string]string{".git/HEAD": "x", ".gitignore": "*.log\n", "proj/a/debug.log": "x"}, "proj/a/debug.log", true},
		{"project root rules apply inside a nested repository", map[string]string{"proj/.gitignore": "*.log\n", "proj/repo/.git/HEAD": "x", "proj/repo/a/debug.log": "x"}, "proj/repo/a/debug.log", false},
	}
	for name, option := range gitSemanticsStates() {
		t.Run(name, func(t *testing.T) {
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					tree := singleFileTree(t, tt.files)
					allowed, err := singleFileFilter(filepath.Join(tree, "proj"), option).IsFileAllowed(filepath.Join(tree, filepath.FromSlash(tt.input)), singleFileRuleFiles, nil)
					require.NoError(t, err)
					assert.Equal(t, tt.want, allowed)
				})
			}
		})
	}
}

func TestIsFileAllowed_ProjectRootMustContainFile(t *testing.T) {
	tree := singleFileTree(t, map[string]string{"proj/a.txt": "x", "projects/b.txt": "x"})
	proj := filepath.Join(tree, "proj")
	for file, root := range map[string]string{
		filepath.Join(tree, "projects", "b.txt"):             proj,
		tree + filepath.FromSlash("/proj/../projects/b.txt"): proj,
		filepath.Join(proj, "a.txt"):                         filepath.Join(proj, "a.txt"),
	} {
		allowed, err := singleFileFilter(root).IsFileAllowed(file, singleFileRuleFiles, nil)
		require.ErrorContains(t, err, "is not inside the project root")
		assert.False(t, allowed)
	}
	requireAllowedIn(t, proj, filepath.Join(proj, "a.txt"))
	requireAllowedIn(t, proj+string(filepath.Separator), filepath.Join(proj, "a.txt"))
	requireAllowedIn(t, tree+filepath.FromSlash("/projects/../proj"), filepath.Join(proj, "a.txt"))
	createFileInPath(t, filepath.Join(proj, "..cache", "x.txt"), []byte("x"))
	requireAllowedIn(t, proj, filepath.Join(proj, "..cache", "x.txt"))
	t.Chdir(tree)
	requireAllowedIn(t, "proj", filepath.Join("proj", "a.txt"))
}

func TestIsFileAllowed_SymlinkedProjectRoot(t *testing.T) {
	tree := singleFileTree(t, map[string]string{"real/.gitignore": "*.log\n", "real/a/debug.log": "x", "real/a/main.go": "x"})
	alias := filepath.Join(tree, "alias")
	createSymlink(t, "real", alias)
	filter := singleFileFilter(alias)
	allowed, err := filter.IsFileAllowed(filepath.Join(alias, "a", "debug.log"), singleFileRuleFiles, nil)
	require.NoError(t, err)
	assert.False(t, allowed)
	allowed, err = filter.IsFileAllowed(filepath.Join(alias, "a", "main.go"), singleFileRuleFiles, nil)
	require.NoError(t, err)
	assert.True(t, allowed)
}

func TestIsFileAllowed_ProjectRootAndFileUseDifferentSpellingsOfTheSameFolder(t *testing.T) {
	tree := singleFileTree(t, map[string]string{"real/.gitignore": "*.log\n", "real/main.go": "x", "real/a/debug.log": "x", "real/a/main.go": "x", "real/sub/x": "x"})
	alias := filepath.Join(tree, "alias")
	createSymlink(t, "real", alias)
	realDir := filepath.Join(tree, "real")

	for name, tc := range map[string]struct{ root, dir string }{
		"real file, aliased root": {root: alias, dir: filepath.Join(realDir, "a")},
		"aliased file, real root": {root: realDir, dir: filepath.Join(alias, "a")},
	} {
		t.Run(name, func(t *testing.T) {
			filter := singleFileFilter(tc.root)
			allowed, err := filter.IsFileAllowed(filepath.Join(tc.dir, "debug.log"), singleFileRuleFiles, nil)
			require.NoError(t, err)
			assert.False(t, allowed)
			allowed, err = filter.IsFileAllowed(filepath.Join(tc.dir, "main.go"), singleFileRuleFiles, nil)
			require.NoError(t, err)
			assert.True(t, allowed)
		})
	}

	createSymlink(t, "..", filepath.Join(realDir, "sub", "back"))
	backFile := filepath.Join(realDir, "sub", "back", "main.go")
	allowed, err := singleFileFilter(alias).IsFileAllowed(backFile, singleFileRuleFiles, nil)
	require.NoError(t, err)
	assert.False(t, allowed)
	legacyOpt := WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_LEGACY_BEHAVIOUR: true})) //nolint:misspell // matches backend feature flag name
	allowed, err = singleFileFilter(alias, legacyOpt).IsFileAllowed(backFile, singleFileRuleFiles, nil)
	require.NoError(t, err)
	assert.True(t, allowed)
}

func TestIsFileAllowed_GlobsRelativeAndErrors(t *testing.T) {
	root := singleFileTree(t, map[string]string{"a.txt": "x", "b.go": "x", "b": "x", "c.txt": "x", "x.txt": "x", ".gitignore": "b\n!a.txt\nx.txt\n", ".snyk": "exclude:\n  global:\n    - '!x.txt'\n"})
	filter := singleFileFilter("")
	for _, names := range [][]string{singleFileRuleFiles, {".snyk", ".gitignore"}} {
		for file, want := range map[string]bool{"a.txt": true, "c.txt": false, "b.go": true, "x.txt": true} {
			allowed, err := filter.IsFileAllowed(filepath.Join(root, file), names, []string{"**/*.txt"})
			require.NoError(t, err)
			assert.Equal(t, want, allowed, file)
		}
	}
	t.Chdir(root)
	requireAllowed(t, true, "a.txt")
	requireAllowed(t, false, "b")
	allowed, err := filter.IsFileAllowed("", singleFileRuleFiles, nil)
	require.ErrorContains(t, err, "empty")
	assert.False(t, allowed)
	allowed, err = filter.IsFileAllowed(root, singleFileRuleFiles, nil)
	require.ErrorContains(t, err, "is a directory")
	require.ErrorContains(t, err, root)
	assert.False(t, allowed)
	allowed, err = filter.IsFileAllowed(filepath.Join(root, "missing.go"), singleFileRuleFiles, nil)
	require.ErrorIs(t, err, fs.ErrNotExist)
	assert.False(t, allowed)
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		lockPath(t, filepath.Join(root, ".gitignore"), 0o644)
		allowed, err = filter.IsFileAllowed(filepath.Join(root, "a.txt"), singleFileRuleFiles, nil)
		require.ErrorIs(t, err, fs.ErrPermission)
		assert.False(t, allowed)
	}
}

func TestIsFileAllowed_IgnoresRuleFileNamesWithSeparator(t *testing.T) {
	root := singleFileTree(t, map[string]string{"outside.ign": "*.txt\n", "proj/a.txt": "x"})
	names := []string{"../outside.ign", filepath.Join("..", "outside.ign")}
	allowed, err := singleFileFilter("").IsFileAllowed(filepath.Join(root, "proj", "a.txt"), names, nil)
	require.NoError(t, err)
	assert.True(t, allowed)
}

func TestIsFileAllowed_NegationInExcludedFolder(t *testing.T) {
	for _, gitSemantics := range []bool{true, false} {
		root := singleFileTree(t, map[string]string{".git/HEAD": "x", ".gitignore": "sub/\n!sub/keep.go\n", "sub/keep.go": "x"})
		requireAllowed(t, !gitSemantics, filepath.Join(root, "sub", "keep.go"), WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_GIT_SEMANTICS: gitSemantics})))
	}
}

func TestIsFileAllowed_ThroughDirectorySymlink(t *testing.T) {
	for name, option := range gitSemanticsStates() {
		t.Run(name, func(t *testing.T) {
			for _, marker := range []string{"not-git", ".git/HEAD", "real/.git/HEAD"} {
				root := singleFileTree(t, map[string]string{marker: "x", "real/.gitignore": "*.log\n", "real/main.go": "x", "real/debug.log": "x", "real/sub/y.go": "x", "real/sub/debug.log": "x", "x.go": "x"})
				alias := filepath.Join(root, "alias")
				createSymlink(t, "real", alias)
				createSymlink(t, filepath.Join("real", "sub"), filepath.Join(root, "ln"))
				var lnLogs bytes.Buffer
				lnLogger := zerolog.New(zerolog.SyncWriter(&lnLogs))
				lnRecorder := newMetricsRecorder(t)
				requireAllowedLogging(t, false, "", root+filepath.FromSlash("/ln/../x.go"), &lnLogger, option, WithMetrics(lnRecorder))
				requireLoggedAndCounted(t, &lnLogs, lnRecorder, filepath.Join(root, "ln"))
				projectRoot := ""
				if marker != ".git/HEAD" {
					var logs bytes.Buffer
					logger := zerolog.New(zerolog.SyncWriter(&logs))
					requireAllowedLogging(t, true, "", filepath.Join(alias, "main.go"), &logger, option)
					requireAllowedLogging(t, false, "", filepath.Join(alias, "debug.log"), &logger, option)
					requireAllowedLogging(t, marker == "not-git", "", filepath.Join(alias, "sub", "debug.log"), &logger, option)
					assert.Empty(t, logs.String())
					projectRoot = root
				}
				// The rule file behind a symlinked folder below the boundary must not even be opened.
				lockPath(t, filepath.Join(root, "real", ".gitignore"), 0o644)
				recorder := newMetricsRecorder(t)
				var logs bytes.Buffer
				logger := zerolog.New(zerolog.SyncWriter(&logs))
				requireAllowedLogging(t, false, projectRoot, filepath.Join(alias, "main.go"), &logger, option, WithMetrics(recorder))
				requireLoggedAndCounted(t, &logs, recorder, alias)
			}

			t.Run("symlink below git repo to another git repo", func(t *testing.T) {
				check := func(want bool, file string, skipped ...string) {
					t.Helper()
					recorder := newMetricsRecorder(t)
					var logs bytes.Buffer
					logger := zerolog.New(zerolog.SyncWriter(&logs))
					requireAllowedLogging(t, want, "", file, &logger, option, WithMetrics(recorder))
					requireLoggedAndCounted(t, &logs, recorder, skipped...)
				}

				repo := singleFileTree(t, map[string]string{".git/HEAD": "x", "main.go": "x"})
				other := singleFileTree(t, map[string]string{".git/HEAD": "x", ".gitignore": "*.log\n", "main.go": "x", "sub/main.go": "x"})
				ext := filepath.Join(repo, "ext")
				createSymlink(t, other, ext)
				lockPath(t, filepath.Join(other, ".gitignore"), 0o644)

				for _, file := range []string{filepath.Join(ext, "main.go"), filepath.Join(ext, "sub", "main.go")} {
					check(false, file, ext)
				}

				linkedRepo := filepath.Join(t.TempDir(), "linked-repo")
				createSymlink(t, repo, linkedRepo)
				check(false, filepath.Join(linkedRepo, "ext", "main.go"), filepath.Join(linkedRepo, "ext"))
				check(true, filepath.Join(linkedRepo, "main.go"))

				self := filepath.Join(repo, "self")
				createSymlink(t, ".", self)
				for _, file := range []string{filepath.Join(self, "main.go"), filepath.Join(self, "self", "main.go")} {
					check(false, file, self)
				}

				nestedOther := singleFileTree(t, map[string]string{"nested/.git/HEAD": "x", "nested/.gitignore": "*.log\n", "nested/main.go": "x"})
				link := filepath.Join(repo, "link")
				createSymlink(t, nestedOther, link)
				lockPath(t, filepath.Join(nestedOther, "nested", ".gitignore"), 0o644)
				check(false, filepath.Join(link, "nested", "main.go"), link)

				outer := singleFileTree(t, map[string]string{".git/HEAD": "x", "rules": "*.go\n", "sub/.git/HEAD": "x"})
				createSymlink(t, filepath.Join(outer, "rules"), filepath.Join(outer, ".gitignore"))
				outerSubExt := filepath.Join(outer, "sub", "ext")
				createSymlink(t, other, outerSubExt)
				check(false, filepath.Join(outerSubExt, "main.go"), outerSubExt)
			})
		})
	}
}

func TestIsFileAllowed_SymlinkedFile(t *testing.T) {
	for name, option := range gitSemanticsStates() {
		t.Run(name, func(t *testing.T) {
			root := singleFileTree(t, map[string]string{"real.go": "x"})
			link, broken := filepath.Join(root, "link.go"), filepath.Join(root, "broken.go")
			createSymlink(t, "real.go", link)
			createSymlink(t, "missing.go", broken)
			recorder := newMetricsRecorder(t)
			var logs bytes.Buffer
			logger := zerolog.New(zerolog.SyncWriter(&logs))
			filter := singleFileFilterLogging("", &logger, option, WithMetrics(recorder))
			for _, file := range []string{link, broken} {
				for range 2 {
					allowed, err := filter.IsFileAllowed(file, singleFileRuleFiles, nil)
					requireSymlinkCatalogError(t, err, file)
					assert.False(t, allowed)
				}
			}
			allowed, err := filter.IsFileAllowed(filepath.Join(root, "real.go"), singleFileRuleFiles, nil)
			require.NoError(t, err)
			assert.True(t, allowed)
			requireLoggedAndCounted(t, &logs, recorder, link, link, broken, broken)
		})
	}
}

func TestIsFileAllowed_TrackedFile(t *testing.T) {
	root := singleFileTree(t, map[string]string{".gitignore": "*.env\n", "tracked.env": "x"})
	repo, err := git.PlainInit(root, false)
	require.NoError(t, err)
	worktree, err := repo.Worktree()
	require.NoError(t, err)
	_, err = worktree.Add("tracked.env")
	require.NoError(t, err)
	for _, enabled := range []bool{false, true} {
		requireAllowed(t, enabled, filepath.Join(root, "tracked.env"), WithConfig(newTestConfig(map[string]bool{FF_GITIGNORE_RESPECT_TRACKED_FILES: enabled})))
	}
}

func TestIsFileAllowed_SkipsSymlinkedRuleFile(t *testing.T) {
	for name, option := range gitSemanticsStates() {
		t.Run(name, func(t *testing.T) {
			root := singleFileTree(t, map[string]string{"a.js": "x"})
			rules := filepath.Join(singleFileTree(t, map[string]string{"rules": "*.js\n"}), "rules")
			ruleLink := filepath.Join(root, ".gitignore")
			createSymlink(t, rules, ruleLink)
			snykLink := filepath.Join(root, ".snyk")
			createSymlink(t, rules, snykLink)
			recorder := newMetricsRecorder(t)
			var logs bytes.Buffer
			logger := zerolog.New(zerolog.SyncWriter(&logs))
			requireAllowedLogging(t, true, "", filepath.Join(root, "a.js"), &logger, option, WithMetrics(recorder))
			requireLoggedAndCounted(t, &logs, recorder, ruleLink, snykLink)
		})
	}
}

//nolint:misspell // matches backend feature flag name
func TestIsFileAllowed_LegacyBehaviour(t *testing.T) {
	boundaries := []struct {
		name           string
		useProjectRoot bool
	}{
		{name: "git boundary", useProjectRoot: false},
		{name: "project root", useProjectRoot: true},
	}
	for _, boundary := range boundaries {
		for _, gitSemantics := range []bool{true, false} {
			name := boundary.name + "/git semantics on"
			if !gitSemantics {
				name = boundary.name + "/git semantics off"
			}
			t.Run(name, func(t *testing.T) {
				files := map[string]string{
					"a.js":         "x",
					"b.go":         "x",
					"real/main.go": "x",
					"real/a.js":    "x",
				}
				if !boundary.useProjectRoot {
					files[".git/HEAD"] = "x"
				}
				root := singleFileTree(t, files)
				projectRoot := ""
				if boundary.useProjectRoot {
					projectRoot = root
				}
				rules := filepath.Join(singleFileTree(t, map[string]string{"rules": "*.js\n"}), "rules")
				createSymlink(t, rules, filepath.Join(root, ".gitignore"))

				fileLink := filepath.Join(root, "link.go")
				brokenLink := filepath.Join(root, "broken.go")
				dirLink := filepath.Join(root, "alias")
				extDir := singleFileTree(t, map[string]string{
					".gitignore":   "*.tmp\n",
					"keep.go":      "x",
					"sub/skip.tmp": "x",
				})
				extLink := filepath.Join(root, "ext-link")
				extGitDir := singleFileTree(t, map[string]string{
					".git/HEAD": "x",
					"main.go":   "x",
					"a.js":      "x",
				})
				extGitLink := filepath.Join(root, "ext-git-link")
				createSymlink(t, "b.go", fileLink)
				createSymlink(t, "missing.go", brokenLink)
				createSymlink(t, "real", dirLink)
				createSymlink(t, extDir, extLink)
				createSymlink(t, extGitDir, extGitLink)

				recorder := newMetricsRecorder(t)
				var logs bytes.Buffer
				logger := zerolog.New(zerolog.SyncWriter(&logs))
				opt := WithConfig(newTestConfig(map[string]bool{
					FF_FILE_FILTER_GIT_SEMANTICS:    gitSemantics,
					FF_FILE_FILTER_LEGACY_BEHAVIOUR: true,
				}))
				filter := singleFileFilterLogging(projectRoot, &logger, opt, WithMetrics(recorder))

				allowed, err := filter.IsFileAllowed(fileLink, singleFileRuleFiles, nil)
				require.NoError(t, err)
				assert.True(t, allowed)

				allowed, err = filter.IsFileAllowed(filepath.Join(dirLink, "main.go"), singleFileRuleFiles, nil)
				require.NoError(t, err)
				assert.True(t, allowed)

				allowed, err = filter.IsFileAllowed(filepath.Join(dirLink, "a.js"), singleFileRuleFiles, nil)
				require.NoError(t, err)
				assert.False(t, allowed)

				allowed, err = filter.IsFileAllowed(filepath.Join(extLink, "keep.go"), singleFileRuleFiles, nil)
				require.NoError(t, err)
				assert.True(t, allowed)

				allowed, err = filter.IsFileAllowed(filepath.Join(extLink, "sub", "skip.tmp"), singleFileRuleFiles, nil)
				require.NoError(t, err)
				assert.False(t, allowed)

				allowed, err = filter.IsFileAllowed(filepath.Join(extGitLink, "main.go"), singleFileRuleFiles, nil)
				require.NoError(t, err)
				assert.True(t, allowed)

				allowed, err = filter.IsFileAllowed(filepath.Join(extGitLink, "a.js"), singleFileRuleFiles, nil)
				require.NoError(t, err)
				assert.Equal(t, !boundary.useProjectRoot, allowed)

				allowed, err = filter.IsFileAllowed(filepath.Join(root, "a.js"), singleFileRuleFiles, nil)
				require.NoError(t, err)
				assert.False(t, allowed)

				allowed, err = filter.IsFileAllowed(filepath.Join(root, "b.go"), singleFileRuleFiles, nil)
				require.NoError(t, err)
				assert.True(t, allowed)

				allowed, err = filter.IsFileAllowed(dirLink, singleFileRuleFiles, nil)
				require.ErrorContains(t, err, "is a directory")
				require.ErrorContains(t, err, dirLink)
				assert.False(t, allowed)

				allowed, err = filter.IsFileAllowed(brokenLink, singleFileRuleFiles, nil)
				require.ErrorIs(t, err, fs.ErrNotExist)
				assert.False(t, allowed)

				assert.Empty(t, logs.String())
				assert.Empty(t, recordedMetrics(t, recorder))

				defaultOpt := WithConfig(newTestConfig(map[string]bool{
					FF_FILE_FILTER_GIT_SEMANTICS:    gitSemantics,
					FF_FILE_FILTER_LEGACY_BEHAVIOUR: false,
				}))
				defaultFilter := singleFileFilterLogging(projectRoot, &log.Logger, defaultOpt)
				allowed, err = defaultFilter.IsFileAllowed(filepath.Join(extLink, "keep.go"), singleFileRuleFiles, nil)
				require.NoError(t, err)
				assert.False(t, allowed)

				allowed, err = defaultFilter.IsFileAllowed(filepath.Join(extGitLink, "main.go"), singleFileRuleFiles, nil)
				require.NoError(t, err)
				assert.False(t, allowed)
			})
		}
	}
}

func TestIgnoreRuleOrder_ParentBeforeNested(t *testing.T) {
	// ".github" sorts lexicographically before ".gitignore" and ".snyk", so WalkDir visits
	// ".github/.gitignore" before root ".gitignore". Parent rules must still apply before
	// nested rules so nested overrides win in both GetRules+GetFilteredFiles and IsFileAllowed.
	for _, gitSemantics := range []bool{true, false} {
		name := "git_semantics_off"
		if gitSemantics {
			name = "git_semantics_on"
		}
		t.Run(name, func(t *testing.T) {
			root := singleFileTree(t, map[string]string{
				".gitignore":         "*.yml\n*.txt\n!keep.txt\n",
				".github/.gitignore": "!ci.yml\nkeep.txt\n",
				".github/ci.yml":     "x",
				".github/other.yml":  "x",
				".github/keep.txt":   "x",
				"keep.txt":           "x",
				"other.txt":          "x",
			})
			opt := WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_GIT_SEMANTICS: gitSemantics}))
			filter := NewFileFilter(root, &log.Logger, opt)

			globs, err := filter.GetRules(singleFileRuleFiles)
			require.NoError(t, err)
			folderFiles := drainFilteredFiles(t, filter.GetFilteredFiles(filter.GetAllFiles(), globs))

			cases := []struct {
				rel  string
				want bool
			}{
				{rel: ".github/ci.yml", want: true},     // nested negation overrides parent ignore
				{rel: ".github/other.yml", want: false}, // still ignored by parent
				{rel: ".github/keep.txt", want: false},  // nested ignore overrides parent negation
				{rel: "keep.txt", want: true},           // parent negation still applies at root
				{rel: "other.txt", want: false},         // parent *.txt ignore applies at root
			}
			for _, tc := range cases {
				full := filepath.Join(root, filepath.FromSlash(tc.rel))
				assert.Equal(t, tc.want, slices.Contains(folderFiles, full), "folder scan for %s", tc.rel)
				allowed, err := filter.IsFileAllowed(full, singleFileRuleFiles, nil)
				require.NoError(t, err)
				assert.Equal(t, tc.want, allowed, "IsFileAllowed for %s", tc.rel)
			}
		})
	}
}

//nolint:misspell // matches backend feature flag name
func TestIsFileAllowed_RuleFileStatHandling(t *testing.T) {
	legacyOpt := WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_LEGACY_BEHAVIOUR: true}))

	t.Run("missing rule file is skipped and other rules apply", func(t *testing.T) {
		root := singleFileTree(t, map[string]string{".gitignore": "*.log\n", "a.go": "x", "debug.log": "x"})
		filter := singleFileFilter(root)

		allowed, err := filter.IsFileAllowed(filepath.Join(root, "a.go"), singleFileRuleFiles, nil)
		require.NoError(t, err)
		assert.True(t, allowed)

		allowed, err = filter.IsFileAllowed(filepath.Join(root, "debug.log"), singleFileRuleFiles, nil)
		require.NoError(t, err)
		assert.False(t, allowed)
	})

	t.Run("dangling symlinked rule file is skipped with legacy behaviour enabled", func(t *testing.T) {
		root := singleFileTree(t, map[string]string{"a.js": "x"})
		createSymlink(t, filepath.Join(t.TempDir(), "missing"), filepath.Join(root, ".gitignore"))

		allowed, err := singleFileFilter(root, legacyOpt).IsFileAllowed(filepath.Join(root, "a.js"), singleFileRuleFiles, nil)
		require.NoError(t, err)
		assert.True(t, allowed)
	})

	t.Run("directory named like rule file is skipped", func(t *testing.T) {
		root := singleFileTree(t, map[string]string{"a.js": "x"})
		require.NoError(t, os.Mkdir(filepath.Join(root, ".gitignore"), 0o755))

		allowed, err := singleFileFilter(root).IsFileAllowed(filepath.Join(root, "a.js"), singleFileRuleFiles, nil)
		require.NoError(t, err)
		assert.True(t, allowed)
	})

	t.Run("symlink to directory named like rule file is skipped with legacy behaviour enabled", func(t *testing.T) {
		root := singleFileTree(t, map[string]string{"a.js": "x"})
		targetDir := filepath.Join(t.TempDir(), "dir")
		require.NoError(t, os.Mkdir(targetDir, 0o755))
		createSymlink(t, targetDir, filepath.Join(root, ".gitignore"))

		allowed, err := singleFileFilter(root, legacyOpt).IsFileAllowed(filepath.Join(root, "a.js"), singleFileRuleFiles, nil)
		require.NoError(t, err)
		assert.True(t, allowed)
	})

	t.Run("non-ErrNotExist Stat error on rule file returns error", func(t *testing.T) {
		root := singleFileTree(t, map[string]string{"a.js": "x"})
		gitignore := filepath.Join(root, ".gitignore")
		other := filepath.Join(root, "loop")
		createSymlink(t, other, gitignore)
		createSymlink(t, gitignore, other)

		allowed, err := singleFileFilter(root, legacyOpt).IsFileAllowed(filepath.Join(root, "a.js"), singleFileRuleFiles, nil)
		require.Error(t, err)
		assert.False(t, errors.Is(err, fs.ErrNotExist), "expected non-ErrNotExist error, got: %v", err)
		assert.False(t, allowed)
	})
}
