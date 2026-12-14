package utils

import (
	"path"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// scopedMatcher gives the same result as referenceMatcher (go-gitignore semantics, see file_filter_regexp.go), but
// evaluates each path only against the globs that can match it. It is safe for concurrent use.
// go-gitignore matches a pattern only where its literal leading directories appear in the path: at the
// start if the pattern starts with "/", else at the start or after any "/" (a superset, as go-gitignore
// anchors some of these too). With many nested ignore files, most globs cannot match a given path. Each
// glob is compiled once, when a path first needs it, and folders with the same set of scopes share one
// list of applicable globs.
// A regular expression only runs on paths that contain all literals it requires.
type scopedMatcher struct {
	globs      []scopedGlob
	scopes     []string
	byDir      sync.Map
	byScopeSet sync.Map
}

type scopedGlob struct {
	regexp     func() *regexp.Regexp // nil result when go-gitignore drops the glob
	required   []string              // literals that every path the glob matches contains
	negated    bool
	folderOnly bool // matches folders only, see cutFolderSlash
	scopeIndex int  // index into scopes, -1 when the glob can match any path
}

// literalPrefixTerminators lists the characters that end the literal prefix of a glob, i.e. the part that
// go-gitignore matches character by character: glob syntax, escapes, regex metacharacters it passes
// through, and U+FFFD, which also matches invalid UTF-8.
// It is a conservative safety net: we do not try to predict what a glob matches past any of these, as a
// wrong guess would skip paths it should match. The scope stops before the first such character, and a
// glob that has one in its first folder gets no scope and is checked against every path.
const literalPrefixTerminators = `*?[\+()}$^` + "\uFFFD"

// newScopedMatcher compiles globs. With gitSemantics every glob matches only the path it names (see exactExpr),
// and a glob ending in "/" matches folders only (see cutFolderSlash).
func newScopedMatcher(globs []string, gitSemantics bool) *scopedMatcher {
	m := &scopedMatcher{globs: make([]scopedGlob, len(globs))}

	indexOfScope := map[string]int{}
	for i, glob := range globs {
		rest, folderOnly := cutFolderSlash(glob, gitSemantics)
		expr, negated := globRegexp(rest)
		required := requiredLiterals(expr)
		if gitSemantics {
			expr = exactExpr(expr)
		}
		m.globs[i] = scopedGlob{regexp: lazyRegexp(expr), required: required, negated: negated, folderOnly: folderOnly, scopeIndex: -1}

		scope := scopeOfGlob(rest)
		if scope == "" {
			continue
		}
		index, ok := indexOfScope[scope]
		if !ok {
			index = len(m.scopes)
			indexOfScope[scope] = index
			m.scopes = append(m.scopes, scope)
		}
		m.globs[i].scopeIndex = index
	}
	return m
}

// globPattern trims glob as go-gitignore does before it compiles a line, even where git does not, so that
// negation and scopes follow what the library matches. Comments give an empty pattern.
func globPattern(glob string) (pattern string, negated bool) {
	pattern = strings.TrimRight(glob, "\r")
	if strings.HasPrefix(pattern, "#") {
		return "", false
	}
	// go-gitignore trims leading spaces before looking for "!", although git keeps them.
	return strings.CutPrefix(strings.Trim(pattern, " "), "!")
}

// cutFolderSlash returns glob without the "/" that makes it match folders only, and whether it had one. Only with
// git semantics: without them a trailing "/" keeps its old meaning. A comment or a bare "/" is returned unchanged.
func cutFolderSlash(glob string, gitSemantics bool) (rest string, folderOnly bool) {
	if !gitSemantics {
		return glob, false
	}
	trimmed := strings.TrimRight(strings.TrimRight(glob, "\r"), " ")
	rest, folderOnly = strings.CutSuffix(trimmed, "/")
	if !folderOnly {
		return glob, false
	}
	rest = keepTrailingSpace(rest)
	if pattern, _ := globPattern(rest); pattern == "" {
		return glob, false
	}
	return rest, true
}

// keepTrailingSpace turns a space that ends a folder name into "[ ]", since globPattern would trim it. Git keeps
// the space: "foo /" names the folder "foo ".
func keepTrailingSpace(name string) string {
	name, hasSpace := strings.CutSuffix(name, " ")
	if !hasSpace {
		return name
	}
	backslashes := len(name) - len(strings.TrimRight(name, `\`))
	if backslashes%2 == 1 {
		name = name[:len(name)-1] // the space is escaped, so the backslash before it goes
	}
	return name + "[ ]"
}

// scopeOfGlob mirrors how go-gitignore turns a line into a regular expression. It returns the literal
// leading directories of glob, ending in "/", or "" whenever they are not required literally.
// This is a conservative safety net: if the leading folders contain any of literalPrefixTerminators, or a
// construct that could make them optional, we cannot be sure which paths the glob may match. It then gets
// no scope ("") and is checked against every path, or keeps only the folders before the first such character.
// TestScopedMatcher_MatchesReferenceForGeneratedGlobs checks the scopes against referenceMatcher.
func scopeOfGlob(glob string) string {
	pattern, _ := globPattern(glob)
	// go-gitignore strips one more leading "#" or "!", and compiles a leading "/**/" to an optional
	// prefix. "|", "{" and its "#$~" placeholder for "*" reach the regular expression unescaped, where
	// they can make the leading directories optional.
	if strings.HasPrefix(pattern, "#") || strings.HasPrefix(pattern, "!") || strings.HasPrefix(pattern, "/**/") ||
		strings.ContainsAny(pattern, "|{") || strings.Contains(pattern, "#$~") {
		return ""
	}

	literalEnd := strings.IndexAny(pattern, literalPrefixTerminators)
	if literalEnd == -1 {
		literalEnd = len(pattern)
	}

	// go-gitignore compiles a "/**" that is not "/**/" to "(|/.*)", so "dir/**" also matches a file named "dir".
	literalPrefix := pattern[:literalEnd]
	afterLiteral := pattern[literalEnd:]
	followedByRecursiveStars := strings.HasPrefix(afterLiteral, "**") && !strings.HasPrefix(afterLiteral, "**/")
	if strings.HasSuffix(literalPrefix, "/") && followedByRecursiveStars {
		literalPrefix = strings.TrimSuffix(literalPrefix, "/")
	}
	scope, _ := path.Split(literalPrefix)
	return scope
}

func (m *scopedMatcher) MatchesPath(filePath string) bool { return m.matches(filePath, false) }

// MatchesFolder reports whether the globs ignore filePath as a folder. Folder-only globs match only here.
func (m *scopedMatcher) MatchesFolder(filePath string) bool { return m.matches(filePath, true) }

func (m *scopedMatcher) matches(filePath string, isFolder bool) bool {
	slashPath := filepath.ToSlash(filePath)
	dir, _ := path.Split(slashPath)
	globs := m.globsFor(dir)
	// go-gitignore's result is decided by the last glob that matches the path.
	for i := len(globs) - 1; i >= 0; i-- {
		glob := globs[i]
		if glob.folderOnly && !isFolder {
			continue
		}
		if glob.matches(slashPath) {
			return !glob.negated
		}
	}
	return false
}

func (m *scopedMatcher) globsFor(dir string) []*scopedGlob {
	if globs, ok := globsOf(m.byDir.Load(dir)); ok {
		return globs
	}

	inScope := make([]bool, len(m.scopes))
	var key strings.Builder
	for i, scope := range m.scopes {
		if scopeAppliesTo(scope, dir) {
			inScope[i] = true
			key.WriteString(strconv.Itoa(i))
			key.WriteByte(',')
		}
	}

	scopeSet := key.String()
	globs, ok := globsOf(m.byScopeSet.Load(scopeSet))
	if !ok {
		for i := range m.globs {
			glob := &m.globs[i]
			if glob.scopeIndex < 0 || inScope[glob.scopeIndex] {
				globs = append(globs, glob)
			}
		}
		globs, _ = globsOf(m.byScopeSet.LoadOrStore(scopeSet, globs))
	}
	m.byDir.Store(dir, globs)
	return globs
}

func globsOf(cached any, _ bool) ([]*scopedGlob, bool) {
	globs, ok := cached.([]*scopedGlob)
	return globs, ok
}

// scopeAppliesTo reports whether a path in dir, which ends in "/" or is empty, can match a glob with this scope.
func scopeAppliesTo(scope, dir string) bool {
	if strings.HasPrefix(scope, "/") {
		// go-gitignore compiles a leading "/" to "^(|/)", so the pattern also matches without it.
		return strings.HasPrefix(dir, scope) || strings.HasPrefix(dir, strings.TrimPrefix(scope, "/"))
	}
	return strings.HasPrefix(dir, scope) || strings.Contains(dir, "/"+scope)
}

func (g *scopedGlob) matches(path string) bool {
	for _, literal := range g.required {
		if !strings.Contains(path, literal) {
			return false
		}
	}
	compiled := g.regexp()
	return compiled != nil && compiled.MatchString(path)
}

// requiredLiterals returns the literals at the top level of expr, longest first. Every string that
// expr matches contains all of them. Literals with U+FFFD are left out, as expr matches U+FFFD on
// invalid UTF-8 bytes.
func requiredLiterals(expr string) []string {
	parsed, err := syntax.Parse(expr, syntax.Perl)
	if err != nil || parsed.Op != syntax.OpConcat {
		return nil
	}
	var literals []string
	for _, sub := range parsed.Sub {
		if sub.Op == syntax.OpLiteral && sub.Flags&syntax.FoldCase == 0 && !slices.Contains(sub.Rune, utf8.RuneError) {
			literals = append(literals, string(sub.Rune))
		}
	}
	slices.SortStableFunc(literals, func(a, b string) int { return len(b) - len(a) })
	return literals
}

// lazyRegexp defers compiling expr, as most globs of a large tree never get past the scope and literal
// checks. Like go-gitignore, it gives nil for an empty or invalid expression. Concurrent callers share
// one compilation.
func lazyRegexp(expr string) func() *regexp.Regexp {
	return sync.OnceValue(func() *regexp.Regexp {
		if expr == "" {
			return nil
		}
		compiled, err := regexp.Compile(expr)
		if err != nil {
			return nil
		}
		return compiled
	})
}
