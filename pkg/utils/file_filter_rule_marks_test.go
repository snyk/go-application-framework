package utils

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-git/go-git/v5/plumbing/format/gitignore"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ruleMarkTreeFiles are the files of the tree the rule mark tests filter. Paths are relative to the tree root.
var ruleMarkTreeFiles = []string{
	"node_modules/a.js", "dist/b.js", "x.log", "keep.log", "src/gen/c.js", "src/main.js", "src/sub/d.ts",
	"src/x.log", "foo/e.js", "foo/bar/f.js", "bar/foo", "docs/readme.md", "keep.txt",
}

const ruleMarkTreeGitignore = "node_modules\ndist/\n*.log\n!keep.log\nsrc/gen\n"

func newRuleMarkTree(t *testing.T, gitignore string) string {
	t.Helper()
	root := t.TempDir()
	for _, file := range ruleMarkTreeFiles {
		path := filepath.Join(root, file)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))
	}
	require.NoError(t, os.WriteFile(filepath.Join(root, ".gitignore"), []byte(gitignore), 0o600))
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

func TestFileFilter_GetRules_plainGlobsWorkWithPlainGitignoreMatcher(t *testing.T) {
	t.Run("flag off: every rule is a plain glob and the plain matcher ignores what git ignores", func(t *testing.T) {
		root := newRuleMarkTree(t, ruleMarkTreeGitignore)
		fw := NewFileFilter(root, &log.Logger, WithConfig(newTestConfig(map[string]bool{FF_GITIGNORE_RESPECT_TRACKED_FILES: false})))

		rules, err := fw.GetRules([]string{".gitignore"})
		require.NoError(t, err)
		for _, rule := range rules {
			assert.False(t, strings.HasPrefix(rule, "#"), "rule %q carries a private mark", rule)
		}

		var ignored, kept []string
		for _, file := range ruleMarkTreeFiles {
			if plainMatcherIgnores(t, rules, root, file) {
				ignored = append(ignored, file)
			} else {
				kept = append(kept, file)
			}
		}
		assert.ElementsMatch(t, []string{"node_modules/a.js", "dist/b.js", "x.log", "src/gen/c.js", "src/x.log"}, ignored)
		assert.ElementsMatch(t, []string{"keep.log", "src/main.js", "src/sub/d.ts", "foo/e.js", "foo/bar/f.js", "bar/foo", "docs/readme.md", "keep.txt"}, kept)
	})

	t.Run("flag on: no rule carries a private mark, with or without the gitignore prefix", func(t *testing.T) {
		root := newRuleMarkTree(t, ruleMarkTreeGitignore)
		fw := NewFileFilter(root, &log.Logger, WithConfig(newTestConfig(map[string]bool{FF_GITIGNORE_RESPECT_TRACKED_FILES: true})))

		rules, err := fw.GetRules([]string{".gitignore"})
		require.NoError(t, err)
		for _, rule := range rules {
			plain := strings.TrimPrefix(rule, gitIgnoreGlobPrefix)
			assert.False(t, strings.HasPrefix(plain, "#"), "rule %q carries a private mark", rule)
		}
	})
}

func TestFileFilter_GetFilteredFiles_roundTripKeepsFilesOfGetRules(t *testing.T) {
	cases := []struct {
		name      string
		gitignore string
		expected  []string
	}{
		{
			name:      "excludes, a negation and a folder",
			gitignore: ruleMarkTreeGitignore,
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
			expected:  []string{".gitignore", "dist/b.js", "docs/readme.md", "foo/bar/f.js", "foo/e.js", "keep.log", "keep.txt", "node_modules/a.js", "src/gen/c.js", "src/main.js", "src/sub/d.ts", "src/x.log", "x.log"},
		},
	}

	for _, tc := range cases {
		for _, flag := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/trackedFiles=%t", tc.name, flag), func(t *testing.T) {
				root := newRuleMarkTree(t, tc.gitignore)
				fw := NewFileFilter(root, &log.Logger, WithConfig(newTestConfig(map[string]bool{FF_GITIGNORE_RESPECT_TRACKED_FILES: flag, FF_FILE_FILTER_GIT_SEMANTICS: true})))

				rules, err := fw.GetRules([]string{".gitignore"})
				require.NoError(t, err)

				assert.Equal(t, tc.expected, keptFiles(t, root, fw, rules))
			})
		}
	}
}

// With "*" and "!src/", git keeps none of the files under src/, because "*" still matches each of them. The folder-only
// negation is a plain "!/…/src/", which a plain consumer reads as folders only, so it also keeps none of them.
func TestFileFilter_GetFilteredFiles_foreignInstanceFiltersPlainGlobsAsPlain(t *testing.T) {
	root := newRuleMarkTree(t, "*\n!src/\n")
	producer := NewFileFilter(root, &log.Logger, WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_GIT_SEMANTICS: true})))
	rules, err := producer.GetRules([]string{".gitignore"})
	require.NoError(t, err)

	t.Run("the producing filter applies the exact marks", func(t *testing.T) {
		assert.Empty(t, keptFiles(t, root, producer, rules))
	})

	t.Run("another filter applies the plain globs", func(t *testing.T) {
		consumer := NewFileFilter(root, &log.Logger, WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_GIT_SEMANTICS: true})))
		assert.Empty(t, keptFiles(t, root, consumer, rules))
	})
}

// A caller glob with a private mark was a gitignore comment before marks existed, so it must match nothing.
func TestFileFilter_GetFilteredFiles_callerExactGlobMatchesNothing(t *testing.T) {
	root := newRuleMarkTree(t, "")
	fw := NewFileFilter(root, &log.Logger)

	kept := keptFiles(t, root, fw, []string{"#exact:" + filepath.ToSlash(root) + "/**/x.log"})

	assert.Equal(t, []string{".gitignore", "bar/foo", "dist/b.js", "docs/readme.md", "foo/bar/f.js", "foo/e.js", "keep.log", "keep.txt", "node_modules/a.js", "src/gen/c.js", "src/main.js", "src/sub/d.ts", "src/x.log", "x.log"}, kept)
}

// The store keeps marks by plain glob, so the order, duplicates and subset of the globs passed to restore, and
// calls that returned the same glob, must not change the mark a glob gets.
func TestRuleMarkStore_restoreAppliesMarkByGlobWhateverTheOrder(t *testing.T) {
	const exactA, exactB = "#exact:/root/a", "#exact:/root/b"
	var store ruleMarkStore
	first := store.stripAndRecord([]string{exactA, exactB})
	second := store.stripAndRecord([]string{exactB})
	plainA, plainB := first[0], first[1]

	cases := []struct {
		name  string
		globs []string
		want  []string
	}{
		{name: "as returned", globs: []string{plainA, plainB}, want: []string{exactA, exactB}},
		{name: "reordered", globs: []string{plainB, plainA}, want: []string{exactB, exactA}},
		{name: "duplicated", globs: []string{plainA, plainA, plainB}, want: []string{exactA, exactA, exactB}},
		{name: "subset", globs: []string{plainB}, want: []string{exactB}},
		{name: "concatenated calls", globs: slices.Concat(first, second), want: []string{exactA, exactB, exactB}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, store.restore(tc.globs))
		})
	}
}

func TestRuleMarkStore_laterCallDoesNotChangeMarkOfEarlierGlob(t *testing.T) {
	var store ruleMarkStore
	first := store.stripAndRecord([]string{"#exact:/root/a"})

	store.stripAndRecord([]string{"/root/a"})

	assert.Equal(t, []string{"#exact:/root/a"}, store.restore(first))
}

func TestRuleMarkStore_restoreDropsCallerGlobsThatCarryAMark(t *testing.T) {
	var store ruleMarkStore
	store.stripAndRecord([]string{"#exact:/root/a", "#gitignore:#exact:!/root/b"})

	cases := []struct {
		name  string
		globs []string
		want  []string
	}{
		{name: "unmarked glob without a record is kept", globs: []string{"/root/c"}, want: []string{"/root/c"}},
		{name: "recorded plain glob gets its mark back", globs: []string{"/root/a"}, want: []string{"#exact:/root/a"}},
		{name: "recorded negation under gitignore gets its mark back", globs: []string{"#gitignore:!/root/b"}, want: []string{"#gitignore:#exact:!/root/b"}},
		{name: "caller mark without a record is dropped", globs: []string{"#exact:/root/c"}, want: []string{}},
		{name: "caller mark under gitignore is dropped", globs: []string{"#gitignore:#exact:/root/c"}, want: []string{}},
		{name: "caller mark on a recorded glob is dropped", globs: []string{"#exact:/root/a"}, want: []string{}},
		{
			name:  "dropped globs leave the others in order",
			globs: []string{"/root/c", "#exact:/root/x", "#gitignore:!/root/b"},
			want:  []string{"/root/c", "#gitignore:#exact:!/root/b"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, store.restore(tc.globs))
		})
	}
}

func TestFileFilter_GetFilteredFiles_secondGetRulesKeepsFilesOfFirst(t *testing.T) {
	for _, flag := range []bool{false, true} {
		t.Run(fmt.Sprintf("trackedFiles=%t", flag), func(t *testing.T) {
			root := newRuleMarkTree(t, ruleMarkTreeGitignore)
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

func TestSplitRuleMark(t *testing.T) {
	cases := []struct {
		name      string
		glob      string
		wantPlain string
		wantMark  string
	}{
		{name: "unmarked glob", glob: "/root/**/foo", wantPlain: "/root/**/foo", wantMark: ""},
		{name: "exact mark", glob: "#exact:/root/**/foo", wantPlain: "/root/**/foo", wantMark: "#exact:"},
		{name: "exact mark on a negation", glob: "#exact:!/root/**/foo", wantPlain: "!/root/**/foo", wantMark: "#exact:"},
		{name: "gitignore prefix around an exact negation", glob: "#gitignore:#exact:!/root/x", wantPlain: "#gitignore:!/root/x", wantMark: "#exact:"},
		{name: "negation without mark", glob: "!/root/x", wantPlain: "!/root/x", wantMark: ""},
		{name: "gitignore prefix without mark", glob: "#gitignore:/root/x", wantPlain: "#gitignore:/root/x", wantMark: ""},
		{name: "unknown prefix is part of the glob", glob: "#foo:/root/x", wantPlain: "#foo:/root/x", wantMark: ""},
		{name: "folder mark", glob: "#folder:/root/**/foo", wantPlain: "/root/**/foo/", wantMark: "#folder:"},
		{name: "folder mark on a negation", glob: "#folder:!/root/**/foo", wantPlain: "!/root/**/foo/", wantMark: "#folder:"},
		{name: "gitignore prefix around a folder negation", glob: "#gitignore:#folder:!/root/x", wantPlain: "#gitignore:!/root/x/", wantMark: "#folder:"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plain, mark := splitRuleMark(tc.glob)

			assert.Equal(t, tc.wantPlain, plain)
			assert.Equal(t, tc.wantMark, mark)
			assert.Equal(t, tc.glob, withRuleMark(plain, mark))
		})
	}
}

func TestSplitRuleMark_folderOnlyMark(t *testing.T) {
	plain, mark := splitRuleMark(gitIgnoreGlobPrefix + folderGlobPrefix + "!/base/foo")

	assert.Equal(t, gitIgnoreGlobPrefix+"!/base/foo/", plain)
	assert.Equal(t, folderGlobPrefix, mark)
	assert.Equal(t, gitIgnoreGlobPrefix+folderGlobPrefix+"!/base/foo", withRuleMark(plain, mark))
}

// "foo" and "foo/" have different plain globs, because a folder-only glob ends in "/". The store keeps both marks.
func TestRuleMarkStore_exactAndFolderOnlyTwinsKeepTheirMarks(t *testing.T) {
	var store ruleMarkStore
	plain := store.stripAndRecord([]string{exactGlobPrefix + "/base/**/foo", folderGlobPrefix + "/base/**/foo"})

	assert.Equal(t, []string{"/base/**/foo", "/base/**/foo/"}, plain)
	assert.Equal(t, []string{exactGlobPrefix + "/base/**/foo", folderGlobPrefix + "/base/**/foo"}, store.restore(plain))
}

// The folder-only glob has a trailing "/", so a plain matcher reads it as folders only, and restore takes the "/" off again.
func TestFileFilter_GetRules_folderOnlyRuleKeepsItsOwnGlob(t *testing.T) {
	for _, flag := range []bool{false, true} {
		t.Run(fmt.Sprintf("trackedFiles=%t", flag), func(t *testing.T) {
			root := newRuleMarkTree(t, "foo\nfoo/\n")
			fw := NewFileFilter(root, &log.Logger, WithConfig(newTestConfig(map[string]bool{FF_GITIGNORE_RESPECT_TRACKED_FILES: flag, FF_FILE_FILTER_GIT_SEMANTICS: true})))

			rules, err := fw.GetRules([]string{".gitignore"})
			require.NoError(t, err)

			prefix := ""
			if flag {
				prefix = gitIgnoreGlobPrefix
			}
			base := prefix + filepath.ToSlash(root)
			require.Equal(t, []string{base + "/**/foo", base + "/**/foo/"}, rootRules(rules, root))
			assert.Equal(t, []string{
				".gitignore", "dist/b.js", "docs/readme.md", "keep.log", "keep.txt", "node_modules/a.js",
				"src/gen/c.js", "src/main.js", "src/sub/d.ts", "src/x.log", "x.log",
			}, keptFiles(t, root, fw, rules))
		})
	}
}

// Plain matchers only see the globs without the "#gitignore:" prefix, so this runs with the tracked-files flag off.
func TestFileFilter_GetFilteredFiles_folderOnlyRuleOnlyFoldersForPlainMatcher(t *testing.T) {
	root := newRuleMarkTree(t, "foo/\n")
	fw := NewFileFilter(root, &log.Logger, WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_GIT_SEMANTICS: true})))

	rules, err := fw.GetRules([]string{".gitignore"})
	require.NoError(t, err)

	assert.Contains(t, keptFiles(t, root, fw, rules), "bar/foo")
	assert.NotContains(t, keptFiles(t, root, fw, rules), "foo/e.js")
	assert.False(t, plainMatcherIgnores(t, rules, root, "bar/foo"), "plain matcher ignores a file named foo")
	assert.True(t, plainMatcherIgnores(t, rules, root, "foo/e.js"), "plain matcher keeps a file inside folder foo")
}

// rootRules returns the globs of GetRules that come from the rules of root, without the built-in ".git" glob.
func rootRules(rules []string, root string) []string {
	base := filepath.ToSlash(root)
	return slices.DeleteFunc(slices.Clone(rules), func(rule string) bool { return !strings.Contains(rule, base) })
}

// A file named foo and a folder foo are both excluded by the two rules, in either order, and a subset keeps only its own meaning.
func TestFileFilter_GetFilteredFiles_folderOnlyAndExactGlobsKeepSeparateMeanings(t *testing.T) {
	root := newRuleMarkTree(t, "foo\nfoo/\n")
	fw := NewFileFilter(root, &log.Logger, WithConfig(newTestConfig(map[string]bool{FF_FILE_FILTER_GIT_SEMANTICS: true})))
	rules, err := fw.GetRules([]string{".gitignore"})
	require.NoError(t, err)
	ownRules := rootRules(rules, root)
	require.Len(t, ownRules, 2)
	plainRule, folderRule := ownRules[0], ownRules[1]

	allButFoo := []string{
		".gitignore", "dist/b.js", "docs/readme.md", "keep.log", "keep.txt", "node_modules/a.js",
		"src/gen/c.js", "src/main.js", "src/sub/d.ts", "src/x.log", "x.log",
	}
	cases := []struct {
		name  string
		globs []string
		want  []string
	}{
		{name: "both as returned", globs: []string{plainRule, folderRule}, want: allButFoo},
		{name: "reversed", globs: []string{folderRule, plainRule}, want: allButFoo},
		{name: "folder-only rule alone keeps the file foo", globs: []string{folderRule}, want: slices.Sorted(slices.Values(append([]string{"bar/foo"}, allButFoo...)))},
		{name: "plain rule alone drops the file foo and the folder", globs: []string{plainRule}, want: allButFoo},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, keptFiles(t, root, fw, tc.globs))
		})
	}
}

// The trailing "/" of a folder-only glob is what tells it apart from the exact glob of the same rule, so an exact
// glob must never end in "/". Checked across rule shapes, with and without git semantics.
func TestParseIgnoreRuleToGlobs_exactGlobNeverEndsWithSlash(t *testing.T) {
	rules := []string{"foo", "foo/", "foo//", "/foo", "/foo/", "a/b", "a/b/", "**/foo", "**/foo/", "foo/**", "foo/**/",
		"foo\\ ", "foo ", "!foo", "!foo/", "a/../b", "..", "/", "//", "*", "f?o", "[ab]", "#x", "foo\\\\"}
	for _, rule := range rules {
		for _, gitSemantics := range []bool{true, false} {
			for _, glob := range parseIgnoreRuleToGlobs(rule, "/root", nil, true, gitSemantics) {
				if strings.HasPrefix(glob, exactGlobPrefix) {
					assert.False(t, strings.HasSuffix(glob, "/"), "rule %q gives exact glob %q ending in /", rule, glob)
				}
			}
		}
	}
}

func TestFileFilter_GetRules_doubleSlashFolderRuleMatchesFolderRule(t *testing.T) {
	root := newRuleMarkTree(t, "foo//\n")
	fw := NewFileFilter(root, &log.Logger)
	rules, err := fw.GetRules([]string{".gitignore"})
	require.NoError(t, err)

	folderFW := NewFileFilter(root, &log.Logger)
	require.NoError(t, os.WriteFile(filepath.Join(root, ".gitignore"), []byte("foo/\n"), 0o600))
	folderRules, err := folderFW.GetRules([]string{".gitignore"})
	require.NoError(t, err)

	assert.Equal(t, keptFiles(t, root, folderFW, folderRules), keptFiles(t, root, fw, rules))
}
