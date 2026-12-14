package utils

import (
	"encoding/json"
	"math/rand/v2"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestScopeOfGlob(t *testing.T) {
	for glob, expected := range map[string]string{
		"/repo/a/**/foo/**":      "/repo/a/",
		"!/repo/a/**/*.txt":      "/repo/a/",
		"/repo/a\\(b\\)/**/foo":  "/repo/",
		"/repo/a\uFFFDb/foo":     "/repo/",
		"/repo/[ab]/foo":         "/repo/",
		"repo/a/**/foo":          "repo/a/",
		"/repo/a/bin/**":         "/repo/a/",
		" /repo/a/foo \r":        "/repo/a/",
		"/foo":                   "/",
		"foo":                    "",
		"/**/.git/**":            "",
		"#gitignore:/repo/a/foo": "",
		"!!/repo/a/foo":          "",
		"!#/repo/a/foo":          "",
		"/repo/a/**/x|y":         "",
		"/repo/a/**/{0}b":        "",
		"/repo/a/#$~":            "",
	} {
		assert.Equal(t, expected, scopeOfGlob(glob), glob)
	}
}

func TestScopedMatcher_MatchesExpectedPaths(t *testing.T) {
	t.Parallel()
	globCases := []struct {
		glob              string
		appliesToRepoMain bool
	}{
		{"**/.git/**", true},
		{"/repo/*/*.go", true},
		{"/repo/**/*.tfvars", true},
		{"/repo/a\uFFFDb/x", true},
		{"/repo/a/**/*.java", false},
		{"!/repo/a/**/keep.java", false},
		{"/repo/a/b/**/*.js", false},
		{"!/repo/a/b/c/**/*.js", false},
		{"/repo/a(b)/x/**", true},
		{"#gitignore:/repo/a/**/*.md", true},
		{"relative/**/*.log", false},
		{"/repo/bin/**", true},
		{" /repo/padded/** \r", true},
		{"/repo/a/**/x|y", true},
		{"/repo/(x", true},
	}
	var globs, expectedGlobs []string
	for _, c := range globCases {
		globs = append(globs, c.glob)
		if c.appliesToRepoMain {
			expectedGlobs = append(expectedGlobs, c.glob)
		}
	}
	paths := map[string]bool{
		"/repo/main.go":         false,
		"/repo/.git/config":     true,
		"/repo/a\xffb/x":        true, // regexps match U+FFFD on invalid UTF-8 bytes
		"/repo/a/z.java":        true,
		"/repo/a/keep.java":     false,
		"repo/a/z.java":         true, // an anchored glob also matches without the leading "/"
		"/repo/a/b/c/z.js":      false,
		"/repo/ab/x/z.go":       true, // "(b)" is a regular expression group
		"/repo/a/doc.md":        false,
		"/other/relative/z.log": false,
		"/repo/bin":             true,
		"/repo/padded/z.go":     true,
		"/other/y":              true,  // "x|y" is an alternation, "y" matches anywhere
		"/repo/\nd/\nz.go":      true,  // "." in the expressions does not match "\n"
		"/repo/(x":              false, // "(" without ")" does not compile, so the glob is dropped
		"main.go":               false,
	}
	actual := newScopedMatcher(globs, false)
	globOf := func(glob string) *scopedGlob { return &actual.globs[slices.Index(globs, glob)] }
	assert.Equal(t, []string{"repo/a", ".java"}, globOf("/repo/a/**/*.java").required) // "/**/" compiles to "(/|/.+/)"
	assert.Nil(t, globOf("/repo/(x").regexp(), "\"(\" without \")\" does not compile, so the glob is dropped")
	assert.Nil(t, globOf("/repo/(x").required)
	applicable := actual.globsFor("/repo/main/")
	require.Len(t, applicable, len(expectedGlobs), "unscoped globs and globs scoped to /repo/")
	for i, glob := range expectedGlobs {
		assert.Same(t, globOf(glob), applicable[i])
	}

	for path, want := range paths {
		t.Run(path, func(t *testing.T) {
			// Parallel subtests share actual, so -race also checks concurrent use.
			t.Parallel()
			assert.Equal(t, want, actual.MatchesPath(path))
		})
	}
}

func TestScopedMatcher_MatchesReferenceForGeneratedGlobs(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	names := []string{"a", "b", "ab", "bin", "foo", "x.txt", "a(b)", "a+b", "c d", "*.txt", "?", "[ab]", "**", "a/b", "foo/**", "foo/*/**", "doc/frotz", "a/**/b.txt", "**/foo", "a|b", "a/{0}b", "a#$~", "a\nb"}
	bases := []string{".", "/repo", "/repo/a", "repo/a", " a", "a ", "/r(x)", "/r+x", "//srv/share"}
	pick := func(s []string) string { return s[r.IntN(len(s))] }

	matched := 0
	for i := range 2000 {
		var globs []string
		for range 1 + r.IntN(6) {
			rule := pick(names)
			switch r.IntN(4) {
			case 0:
				rule = "/" + rule
			case 1:
				rule += "/"
			case 2:
				rule = "!" + rule
			}
			globs = append(globs, parseIgnoreRuleToGlobs(rule, pick(bases), defaultInvalidRules, i%2 == 0, i/2%2 == 0)...)
		}

		var paths []string
		for range 20 {
			var parts []string
			if base := pick(bases); base != "." {
				parts = append(parts, base)
			}
			for range 1 + r.IntN(4) {
				parts = append(parts, strings.Trim(pick(names), "/*?[]!"))
			}
			paths = append(paths, strings.Join(parts, "/"))
		}

		for _, gitSemantics := range []bool{false, true} {
			reference := referenceMatcher(globs, gitSemantics)
			actual := newScopedMatcher(globs, gitSemantics)
			for _, path := range paths {
				want := reference(path, false)
				require.Equal(t, want, actual.MatchesPath(path), "git semantics %v, path %q, globs %q", gitSemantics, path, globs)
				require.Equal(t, reference(path, true), actual.MatchesFolder(path), "git semantics %v, folder %q, globs %q", gitSemantics, path, globs)
				if want {
					matched++
				}
			}
		}
	}
	assert.Greater(t, matched, 1000)
}

func TestScopedMatcher_MatchesEdgeGlobs(t *testing.T) {
	paths := []string{"a", "/a", "/a/b", "/a/c", "!a", "#b", "/a/#b", "a\xffb", "/r/a\xffb/x"}
	for _, tc := range []struct {
		globs   []string
		ignored []string
	}{
		{globs: []string{"/a/**", "!"}, ignored: []string{"a"}},
		{globs: []string{"!"}},
		{globs: []string{"#/a/**", "  ", "\r", "/a"}, ignored: []string{"a", "/a", "/a/b", "/a/c", "/a/#b"}},
		{globs: []string{"/a/**", "! /a/b", "!!a", "\\#b"}, ignored: []string{"#b", "/a/#b"}},
		{globs: []string{"a\uFFFDb", "/r/a\uFFFDb/x"}, ignored: []string{"a\xffb", "/r/a\xffb/x"}}, // regexps match U+FFFD on invalid UTF-8 bytes
	} {
		actual := newScopedMatcher(tc.globs, false)
		for _, path := range tc.ignored {
			require.Contains(t, paths, path)
		}
		for _, path := range paths {
			assert.Equal(t, slices.Contains(tc.ignored, path), actual.MatchesPath(path), "path %q, globs %q", path, tc.globs)
		}
	}

	// Compared with the reference only: the hand-written table above does not list these paths.
	referencePaths := append(slices.Clone(paths), "/a/", "b", "/a/b/c")
	edgeGlobs := []string{"/a/**", "!", "#b", "", "/a/**/", "!/a/b", "\\#b", "a�b", "[ab]", "/", "!/", "/a/ ", "/a/\r", "a//", "a /", `a\ /`}
	for _, gitSemantics := range []bool{false, true} {
		for _, glob := range edgeGlobs {
			for _, globs := range [][]string{{glob}, {"/a/**", glob}} {
				scoped := newScopedMatcher(globs, gitSemantics)
				reference := referenceMatcher(globs, gitSemantics)
				for _, path := range referencePaths {
					assert.Equal(t, reference(path, false), scoped.MatchesPath(path), "git semantics %v, path %q, globs %q", gitSemantics, path, globs)
					assert.Equal(t, reference(path, true), scoped.MatchesFolder(path), "git semantics %v, folder %q, globs %q", gitSemantics, path, globs)
				}
			}
		}
	}
}

func TestGlobRegexp(t *testing.T) {
	for glob, expected := range map[string]string{
		"**/":     `^(|.*/)(|.*/)(|/.*)$`,
		"/**":     `^(|.*/)(|/.*)(|/.*)$`,
		"/**/":    `^(|.*/)(|.*/)(|/.*)$`,
		"*":       `^(|.*/)([^/]*)(|/.*)$`,
		"?":       `^(|.*/)\?(|/.*)$`,
		".":       `^(|.*/)\.(|/.*)$`,
		`\#foo`:   `^(|.*/)\#foo(|/.*)$`,
		`a\*`:     `^(|.*/)a\*(|/.*)$`,
		"[ab]":    `^(|.*/)[ab](|/.*)$`,
		"a/":      `^(|.*/)a/(|.*)$`,
		"/a/b/":   `^(|/)a/b/(|.*)$`,
		"foo/*.x": `^(|/)foo/([^/]*)\.x(|/.*)$`,
		"a/*.txt": `^(|/)a/([^/]*)\.txt(|/.*)$`,
		"a/*x":    `^(|.*/)a/([^/]*)x(|/.*)$`,
		"foo/**x": `^(|.*/)foo(|/.*)x(|/.*)$`,
		"a**/b":   `^(|.*/)a(|.*/)b(|/.*)$`,
		"/a/**/b": `^(|/)a(/|/.+/)b(|/.*)$`,
	} {
		expr, negated := globRegexp(glob)
		assert.Equal(t, expected, expr, glob)
		assert.False(t, negated, glob)
	}
	expr, negated := globRegexp("!foo")
	assert.Equal(t, `^(|.*/)foo(|/.*)$`, expr)
	assert.True(t, negated)
}

// testdata/gitignore_golden.json holds the results go-gitignore (v0.0.0-20210923224102-525f6e181f06) gave for
// these globs and paths when it was generated. The library is not a dependency, so the file is the only
// check of the matchers against it.
func TestScopedMatcher_MatchesGoGitignoreGolden(t *testing.T) {
	t.Parallel()
	var golden struct {
		Paths []string `json:"paths"`
		Cases []struct {
			Globs   []string `json:"globs"`
			Ignored []string `json:"ignored"`
		} `json:"cases"`
	}
	data, err := os.ReadFile("testdata/gitignore_golden.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &golden))

	for _, tc := range golden.Cases {
		scoped := newScopedMatcher(tc.Globs, false)
		reference := referenceMatcher(tc.Globs, false)
		for _, path := range golden.Paths {
			want := slices.Contains(tc.Ignored, path)
			assert.Equal(t, want, scoped.MatchesPath(path), "scoped matcher, path %q, globs %q", path, tc.Globs)
			assert.Equal(t, want, reference(path, false), "reference matcher, path %q, globs %q", path, tc.Globs)
		}
	}
}

func TestRequiredLiterals(t *testing.T) {
	for expr, expected := range map[string][]string{
		`^(|/)repo/a/(|.*/)([^/]*)\.java(|/.*)$`: {"repo/a/", ".java"},
		`^(|.*/)foo(|/.*)$`:                      {"foo"},
		`^(|.*/)a|b(|/.*)$`:                      nil, // top level is an alternation, not a concatenation
		`^(|/)(x`:                                nil, // does not parse
		`^a(|.*/)\.java$`:                        {".java", "a"},
		`^(|.*/)(?i)foo(|/.*)$`:                  nil,
		`^(|.*/)a\x{FFFD}b(|/.*)$`:               nil,
	} {
		assert.Equal(t, expected, requiredLiterals(expr), expr)
	}
}

func TestLazyRegexp(t *testing.T) {
	assert.Nil(t, lazyRegexp("")())
	assert.Nil(t, lazyRegexp("^(x")())
	compiled := lazyRegexp("^a$")
	assert.True(t, compiled().MatchString("a"))
	assert.False(t, compiled().MatchString("ab"))
	assert.Same(t, compiled(), compiled())
}

func TestLazyRegexp_CompilesOnceForConcurrentCallers(t *testing.T) {
	compiled := lazyRegexp("^a$")
	results := make([]*regexp.Regexp, 8)
	var callers sync.WaitGroup
	for i := range results {
		callers.Go(func() { results[i] = compiled() })
	}
	callers.Wait()
	for _, result := range results {
		assert.Same(t, results[0], result)
	}
}

func TestScopedMatcher_GitSemanticsMatchesOnlyTheNamedPath(t *testing.T) {
	for _, tc := range []struct {
		name         string
		gitSemantics bool
		globs        []string
		ignored      []string
		kept         []string
	}{
		{
			name:         "unanchored name, git semantics on",
			gitSemantics: true,
			globs:        []string{"foo"},
			ignored:      []string{"foo", "a/foo"},
			kept:         []string{"foo/a", "a/foo/b", "foobar"},
		},
		{
			name:         "anchored name, git semantics on",
			gitSemantics: true,
			globs:        []string{"/repo/a/b"},
			ignored:      []string{"/repo/a/b"},
			kept:         []string{"/repo/a/b/c", "/repo/a/bc", "/other/repo/a/b"},
		},
		{
			name:         "globstar name, git semantics on",
			gitSemantics: true,
			globs:        []string{"/repo/**/foo"},
			ignored:      []string{"/repo/foo", "/repo/a/foo"},
			kept:         []string{"/repo/a/foo/x", "/repo/foobar"},
		},
		{
			name:         "contents glob also names the folder itself, git semantics on",
			gitSemantics: true,
			globs:        []string{"/repo/a/**"},
			ignored:      []string{"/repo/a", "/repo/a/x", "/repo/a/x/y"},
			kept:         []string{"/repo/ab/x", "/repo/b/a/x"},
		},
		{
			name:         "negation re-includes only the path it names, git semantics on",
			gitSemantics: true,
			globs:        []string{"/repo/a/**", "!/repo/a/keep"},
			ignored:      []string{"/repo/a/x", "/repo/a/keep/x"},
			kept:         []string{"/repo/a/keep"},
		},
		{
			name:         "folder-only glob matches no file, git semantics on",
			gitSemantics: true,
			globs:        []string{"/repo/**/dist/"},
			kept:         []string{"/repo/dist", "/repo/dist/b.js", "/repo/sub/dist/x.js"},
		},
		{
			name:         "folder-only glob keeps matching below the folder, git semantics off",
			gitSemantics: false,
			globs:        []string{"/repo/**/dist/"},
			ignored:      []string{"/repo/dist/b.js", "/repo/sub/dist/x.js"},
			kept:         []string{"/repo/dist"},
		},
		{
			name:         "name glob for contrast, git semantics on",
			gitSemantics: true,
			globs:        []string{"/repo/**/dist"},
			ignored:      []string{"/repo/dist", "/repo/sub/dist"},
			kept:         []string{"/repo/dist/b.js"},
		},
		{
			name:         "name glob for contrast, git semantics off",
			gitSemantics: false,
			globs:        []string{"/repo/**/dist"},
			ignored:      []string{"/repo/dist", "/repo/dist/b.js", "/repo/sub/dist/x.js"},
			kept:         []string{"/repo/distx"},
		},
		{
			name:         "exact and folder-only globs in one list, git semantics on",
			gitSemantics: true,
			globs:        []string{"/repo/a/b", "/repo/**/dist/"},
			ignored:      []string{"/repo/a/b"},
			kept:         []string{"/repo/a/b/c", "/repo/dist", "/repo/dist/b.js"},
		},
		{
			name:         "unanchored name matches below it, git semantics off",
			gitSemantics: false,
			globs:        []string{"foo"},
			ignored:      []string{"foo", "a/foo", "foo/a", "a/foo/b"},
			kept:         []string{"foobar"},
		},
		{
			name:         "globstar name matches below it, git semantics off",
			gitSemantics: false,
			globs:        []string{"/repo/**/foo"},
			ignored:      []string{"/repo/foo", "/repo/a/foo", "/repo/a/foo/x"},
			kept:         []string{"/repo/a/foobar"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			matcher := newScopedMatcher(tc.globs, tc.gitSemantics)
			reference := referenceMatcher(tc.globs, tc.gitSemantics)
			for _, path := range tc.ignored {
				assert.True(t, matcher.MatchesPath(path), "path %q should be ignored", path)
				assert.True(t, reference(path, false), "reference: path %q should be ignored", path)
			}
			for _, path := range tc.kept {
				assert.False(t, matcher.MatchesPath(path), "path %q should be kept", path)
				assert.False(t, reference(path, false), "reference: path %q should be kept", path)
			}
		})
	}
}

// With git semantics a glob ending in "/" matches the folder it names and never a file of that name. The
// files below the folder are left to the folder pass. Without git semantics the glob keeps its old meaning.
func TestScopedMatcher_FolderOnlyGlobMatchesFoldersOnly(t *testing.T) {
	for _, tc := range []struct {
		name         string
		gitSemantics bool
		globs        []string
		path         string
		isFolder     bool
		ignored      bool
	}{
		{name: "folder with the name, git semantics on", gitSemantics: true, globs: []string{"/repo/**/dist/"}, path: "/repo/dist", isFolder: true, ignored: true},
		{name: "folder deeper with the name, git semantics on", gitSemantics: true, globs: []string{"/repo/**/dist/"}, path: "/repo/sub/dist", isFolder: true, ignored: true},
		{name: "file with the name, git semantics on", gitSemantics: true, globs: []string{"/repo/**/dist/"}, path: "/repo/dist", ignored: false},
		{name: "file with the name deeper, git semantics on", gitSemantics: true, globs: []string{"/repo/**/dist/"}, path: "/repo/sub/dist", ignored: false},
		{name: "file below the folder, git semantics on", gitSemantics: true, globs: []string{"/repo/**/dist/"}, path: "/repo/dist/b.js", ignored: false},
		{name: "folder below the folder, git semantics on", gitSemantics: true, globs: []string{"/repo/**/dist/"}, path: "/repo/dist/x", isFolder: true, ignored: false},
		{name: "longer name, git semantics on", gitSemantics: true, globs: []string{"/repo/**/dist/"}, path: "/repo/distx", isFolder: true, ignored: false},
		{name: "unanchored folder-only glob, git semantics on", gitSemantics: true, globs: []string{"foo/"}, path: "a/foo", isFolder: true, ignored: true},
		{name: "unanchored folder-only glob names a file, git semantics on", gitSemantics: true, globs: []string{"foo/"}, path: "a/foo", ignored: false},
		{name: "anchored folder-only glob, git semantics on", gitSemantics: true, globs: []string{"/repo/a/b/"}, path: "/repo/a/b", isFolder: true, ignored: true},
		{name: "anchored folder-only glob names a file, git semantics on", gitSemantics: true, globs: []string{"/repo/a/b/"}, path: "/repo/a/b", ignored: false},
		{name: "file below the folder, git semantics off", gitSemantics: false, globs: []string{"/repo/**/dist/"}, path: "/repo/dist/b.js", ignored: true},
		{name: "file deeper below the folder, git semantics off", gitSemantics: false, globs: []string{"/repo/**/dist/"}, path: "/repo/sub/dist/x.js", ignored: true},
		{name: "file with the name, git semantics off", gitSemantics: false, globs: []string{"/repo/**/dist/"}, path: "/repo/dist", ignored: false},
		{name: "folder with the name, git semantics off", gitSemantics: false, globs: []string{"/repo/**/dist/"}, path: "/repo/dist", isFolder: true, ignored: false},
		{name: "negated folder-only glob re-includes the folder", gitSemantics: true, globs: []string{"/repo/**", "!/repo/**/dist/"}, path: "/repo/dist", isFolder: true, ignored: false},
		{name: "negated folder-only glob does not re-include a file with the name", gitSemantics: true, globs: []string{"/repo/**", "!/repo/**/dist/"}, path: "/repo/dist", ignored: true},
		{name: "folder-only glob with a trailing space after the slash", gitSemantics: true, globs: []string{"/repo/dist/ "}, path: "/repo/dist", isFolder: true, ignored: true},
		{name: "folder-only glob with a trailing space does not match a file", gitSemantics: true, globs: []string{"/repo/dist/ "}, path: "/repo/dist", ignored: false},
		{name: "folder-only glob with a trailing CR after the slash", gitSemantics: true, globs: []string{"/repo/dist/\r"}, path: "/repo/dist", isFolder: true, ignored: true},
		{name: "folder-only glob keeps a space before its slash", gitSemantics: true, globs: []string{"/repo/foo /"}, path: "/repo/foo ", isFolder: true, ignored: true},
		{name: "folder-only glob with a space before its slash does not match the trimmed name", gitSemantics: true, globs: []string{"/repo/foo /"}, path: "/repo/foo", isFolder: true, ignored: false},
		{name: "folder-only glob with a space before its slash does not match a file", gitSemantics: true, globs: []string{"/repo/foo /"}, path: "/repo/foo ", ignored: false},
		{name: "bare slash is inert", gitSemantics: true, globs: []string{"/"}, path: "/repo", isFolder: true, ignored: false},
		{name: "bare negated slash is inert", gitSemantics: true, globs: []string{"/repo/**", "!/"}, path: "/repo/dist", isFolder: true, ignored: true},
		{name: "double slash matches no folder", gitSemantics: true, globs: []string{"foo//"}, path: "a/foo", isFolder: true, ignored: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			matcher := newScopedMatcher(tc.globs, tc.gitSemantics)
			reference := referenceMatcher(tc.globs, tc.gitSemantics)
			got := matcher.MatchesPath(tc.path)
			if tc.isFolder {
				got = matcher.MatchesFolder(tc.path)
			}
			assert.Equal(t, tc.ignored, got, "scopedMatcher: path %q, isFolder %v", tc.path, tc.isFolder)
			assert.Equal(t, tc.ignored, reference(tc.path, tc.isFolder), "reference: path %q, isFolder %v", tc.path, tc.isFolder)
		})
	}
}

func TestExactExpr(t *testing.T) {
	for expr, expected := range map[string]string{
		`^(|.*/)foo(|/.*)$`:       `^(|.*/)foo$`,
		`^(|/)repo/a/b(|/.*)$`:    `^(|/)repo/a/b$`,
		`^(|.*/)foo(|/.*)(|/.*)$`: `^(|.*/)foo(|/.*)$`, // "foo/**"
		`^(|.*/)foo/(|.*)$`:       `^(|.*/)foo/$`,      // a trailing slash in a hand-written glob
		`^(|.*/)foo$`:             `^(|.*/)foo$`,       // no tail to remove
	} {
		assert.Equal(t, expected, exactExpr(expr), expr)
	}
}
