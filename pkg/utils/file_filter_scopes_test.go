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
	actual := newScopedMatcher(globs)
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
		exact := r.IntN(2) == 0 // runs the same globs through the exact path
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
			for _, glob := range parseIgnoreRuleToGlobs(rule, pick(bases), defaultInvalidRules, i%2 == 0, i/2%2 == 0) {
				if exact {
					glob = exactGlobPrefix + glob
				}
				if strings.HasPrefix(glob, exactGlobPrefix) && r.IntN(2) == 0 {
					glob = folderGlobPrefix + strings.TrimPrefix(glob, exactGlobPrefix)
				}
				globs = append(globs, glob)
			}
		}

		reference := referenceMatcher(globs)
		actual := newScopedMatcher(globs)
		for range 20 {
			var parts []string
			if base := pick(bases); base != "." {
				parts = append(parts, base)
			}
			for range 1 + r.IntN(4) {
				parts = append(parts, strings.Trim(pick(names), "/*?[]!"))
			}
			path := strings.Join(parts, "/")
			want := reference(path, false)
			require.Equal(t, want, actual.MatchesPath(path), "path %q, globs %q", path, globs)
			require.Equal(t, reference(path, true), actual.MatchesFolder(path), "folder %q, globs %q", path, globs)
			if want {
				matched++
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
		actual := newScopedMatcher(tc.globs)
		for _, path := range tc.ignored {
			require.Contains(t, paths, path)
		}
		for _, path := range paths {
			assert.Equal(t, slices.Contains(tc.ignored, path), actual.MatchesPath(path), "path %q, globs %q", path, tc.globs)
		}
	}

	// Compared with the reference only: the hand-written table above does not list these paths.
	referencePaths := append(slices.Clone(paths), "/a/", "b", "/a/b/c")
	exactGlobs := []string{"#exact:/a/**", "#exact:!", "#exact:#b", "#exact:", "#exact:/a/**/", "#exact:!/a/b", "#exact:\\#b", "#exact:a�b", "#exact:[ab]"}
	for _, glob := range exactGlobs {
		for _, globs := range [][]string{{glob}, {"/a/**", glob}} {
			scoped := newScopedMatcher(globs)
			reference := referenceMatcher(globs)
			for _, path := range referencePaths {
				assert.Equal(t, reference(path, false), scoped.MatchesPath(path), "path %q, globs %q", path, globs)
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
		scoped := newScopedMatcher(tc.Globs)
		reference := referenceMatcher(tc.Globs)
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

func TestScopedMatcher_MatchesExactGlobsOnlyTheNamedPath(t *testing.T) {
	for _, tc := range []struct {
		name    string
		globs   []string
		ignored []string
		kept    []string
	}{
		{
			name:    "unanchored name",
			globs:   []string{"#exact:foo"},
			ignored: []string{"foo", "a/foo"},
			kept:    []string{"foo/a", "a/foo/b", "foobar"},
		},
		{
			name:    "anchored name",
			globs:   []string{"#exact:/repo/a/b"},
			ignored: []string{"/repo/a/b"},
			kept:    []string{"/repo/a/b/c", "/repo/a/bc", "/other/repo/a/b"},
		},
		{
			name:    "contents glob also names the folder itself",
			globs:   []string{"#exact:/repo/a/**"},
			ignored: []string{"/repo/a", "/repo/a/x", "/repo/a/x/y"},
			kept:    []string{"/repo/ab/x", "/repo/b/a/x"},
		},
		{
			name:    "negation re-includes only the path it names",
			globs:   []string{"#exact:/repo/a/**", "#exact:!/repo/a/keep"},
			ignored: []string{"/repo/a/x", "/repo/a/keep/x"},
			kept:    []string{"/repo/a/keep"},
		},
		{
			name:    "gitignore prefix outside the mark makes a comment",
			globs:   []string{"#gitignore:#exact:foo"},
			ignored: nil,
			kept:    []string{"foo", "a/foo"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			matcher := newScopedMatcher(tc.globs)
			for _, path := range tc.ignored {
				assert.True(t, matcher.MatchesPath(path), "path %q should be ignored", path)
			}
			for _, path := range tc.kept {
				assert.False(t, matcher.MatchesPath(path), "path %q should be kept", path)
			}
		})
	}
}

func TestScopedMatcher_MatchesFolderOnlyGlobsForFoldersOnly(t *testing.T) {
	for _, tc := range []struct {
		name          string
		globs         []string
		fileKept      []string
		folderKept    []string
		folderIgnored []string
	}{
		{
			name:          "unanchored name",
			globs:         []string{"#folder:foo"},
			folderIgnored: []string{"foo", "a/foo"},
			folderKept:    []string{"foo/a", "foobar"},
			fileKept:      []string{"foo", "a/foo"},
		},
		{
			name:          "negated folder re-includes the folder",
			globs:         []string{"#folder:/repo/**", "#folder:!/repo/a"},
			folderIgnored: []string{"/repo/b"},
			folderKept:    []string{"/repo/a"},
			fileKept:      []string{"/repo/a/x", "/repo/b/x"},
		},
		{
			name:       "gitignore prefix outside the mark makes a comment",
			globs:      []string{"#gitignore:#folder:foo"},
			folderKept: []string{"foo", "a/foo"},
			fileKept:   []string{"foo", "a/foo"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			matcher := newScopedMatcher(tc.globs)
			for _, path := range tc.folderIgnored {
				assert.True(t, matcher.MatchesFolder(path), "folder %q should be ignored", path)
			}
			for _, path := range tc.folderKept {
				assert.False(t, matcher.MatchesFolder(path), "folder %q should be kept", path)
			}
			for _, path := range tc.fileKept {
				assert.False(t, matcher.MatchesPath(path), "file %q should be kept", path)
			}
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
