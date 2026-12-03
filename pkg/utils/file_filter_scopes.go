package utils

import (
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	gitignore "github.com/sabhiram/go-gitignore"
)

// scopedMatcher gives the same result as gitignore.CompileIgnoreLines(globs...).MatchesPath, but
// evaluates each path only against the globs that can match it. It is safe for concurrent use.
// go-gitignore matches a pattern only where its literal leading directories appear in the path: at the
// start if the pattern starts with "/", else at the start or after any "/" (a superset, as go-gitignore
// anchors some of these too). With many nested ignore files, most globs cannot match a given path. Each
// glob is compiled once, and folders with the same set of scopes share one list of applicable glob indices.
type scopedMatcher struct {
	globs      []scopedGlob
	scopes     []string
	mu         sync.RWMutex
	byDir      map[string][]int
	byScopeSet map[string][]int
}

type scopedGlob struct {
	matcher    *gitignore.GitIgnore
	negated    bool
	scopeIndex int // index into scopes, -1 when the glob can match any path
}

// literalPrefixTerminators lists the characters that end the literal prefix of a glob, i.e. the part that
// go-gitignore matches character by character: glob syntax, escapes, regex metacharacters it passes
// through, and U+FFFD, which also matches invalid UTF-8.
// It is a conservative safety net: we do not try to predict what a glob matches past any of these, as a
// wrong guess would skip paths it should match. The scope stops before the first such character, and a
// glob that has one in its first folder gets no scope and is checked against every path.
const literalPrefixTerminators = `*?[\+()}$^` + "\uFFFD"

// matchEveryPath compiles to "^(|.*/)|(|/.*)$" and matches every path; "*" misses some paths with newlines.
const matchEveryPath = "|"

func newScopedMatcher(globs []string) *scopedMatcher {
	m := &scopedMatcher{
		globs:      make([]scopedGlob, len(globs)),
		byDir:      map[string][]int{},
		byScopeSet: map[string][]int{},
	}

	indexOfScope := map[string]int{}
	for i, glob := range globs {
		lines := []string{glob}
		_, negated := globPattern(glob)
		if negated {
			lines = []string{matchEveryPath, glob}
		}
		m.globs[i] = scopedGlob{matcher: gitignore.CompileIgnoreLines(lines...), negated: negated, scopeIndex: -1}

		scope := scopeOfGlob(glob)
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

// scopeOfGlob mirrors how go-gitignore turns a line into a regular expression. It returns the literal
// leading directories of glob, ending in "/", or "" whenever they are not required literally.
// This is a conservative safety net: if the leading folders contain any of literalPrefixTerminators, or a
// construct that could make them optional, we cannot be sure which paths the glob may match. It then gets
// no scope ("") and is checked against every path, or keeps only the folders before the first such character.
// TestScopedMatcher_MatchesPlainGitignoreForGeneratedGlobs checks this against go-gitignore on upgrades.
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

func (m *scopedMatcher) MatchesPath(filePath string) bool {
	slashPath := filepath.ToSlash(filePath)
	dir, _ := path.Split(slashPath)
	globIndices := m.globIndicesFor(dir)
	// go-gitignore's result is decided by the last glob that matches the path.
	for i := len(globIndices) - 1; i >= 0; i-- {
		glob := m.globs[globIndices[i]]
		if glob.matcher.MatchesPath(slashPath) != glob.negated {
			return !glob.negated
		}
	}
	return false
}

func (m *scopedMatcher) globIndicesFor(dir string) []int {
	m.mu.RLock()
	globIndices, ok := m.byDir[dir]
	m.mu.RUnlock()
	if ok {
		return globIndices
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

	m.mu.Lock()
	defer m.mu.Unlock()
	globIndices, ok = m.byScopeSet[key.String()]
	if !ok {
		for i, glob := range m.globs {
			if glob.scopeIndex < 0 || inScope[glob.scopeIndex] {
				globIndices = append(globIndices, i)
			}
		}
		m.byScopeSet[key.String()] = globIndices
	}
	m.byDir[dir] = globIndices
	return globIndices
}

// scopeAppliesTo reports whether a path in dir, which ends in "/" or is empty, can match a glob with this scope.
func scopeAppliesTo(scope, dir string) bool {
	if strings.HasPrefix(scope, "/") {
		// go-gitignore compiles a leading "/" to "^(|/)", so the pattern also matches without it.
		return strings.HasPrefix(dir, scope) || strings.HasPrefix(dir, strings.TrimPrefix(scope, "/"))
	}
	return strings.HasPrefix(dir, scope) || strings.Contains(dir, "/"+scope)
}
