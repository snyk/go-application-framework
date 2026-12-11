package utils

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/go-git/go-git/v5"
)

// referenceExclusionPredicate is the exclusion predicate GetFilteredFiles had before excluded-folder
// tracking: it matches target using the matcher the old code chose for file. Tests compare
// GetFilteredFiles with it.
func (fw *FileFilter) referenceExclusionPredicate(globs []string) func(file, target string, isFolder bool) bool {
	if fw.config.GetBool(FF_GITIGNORE_RESPECT_TRACKED_FILES) {
		return fw.referenceTrackedFileExclusionPredicate(globs)
	}
	globPatternMatcher := referenceMatcher(globs)
	return func(_, target string, isFolder bool) bool {
		return globPatternMatcher(target, isFolder)
	}
}

// referenceTrackedFileExclusionPredicate is the exclusion predicate GetFilteredFiles had
// (from origin/main before excluded-folder tracking) when FF_GITIGNORE_RESPECT_TRACKED_FILES
// is enabled. It matches target using the matcher the old code chose for file.
func (fw *FileFilter) referenceTrackedFileExclusionPredicate(globs []string) func(file, target string, isFolder bool) bool {
	allGlobs := make([]string, 0, len(globs))
	hasGitignoreGlobs := false

	for _, glob := range globs {
		if gitignoreGlob, ok := strings.CutPrefix(glob, gitIgnoreGlobPrefix); ok {
			allGlobs = append(allGlobs, gitignoreGlob)
			hasGitignoreGlobs = true
			continue
		}

		allGlobs = append(allGlobs, glob)
	}

	otherMatcher := referenceMatcher(globs)

	allMatcher := referenceMatcher(allGlobs)
	defaultPredicate := func(_, target string, isFolder bool) bool {
		return allMatcher(filepath.ToSlash(target), isFolder)
	}

	if !hasGitignoreGlobs {
		return defaultPredicate
	}

	repo, err := git.PlainOpenWithOptions(fw.path, &git.PlainOpenOptions{
		DetectDotGit: true,
	})
	if err != nil {
		fw.logger.Debug().Msgf("failed to open git repository: %v", err)
		return defaultPredicate
	}

	worktree, err := repo.Worktree()
	if err != nil {
		fw.logger.Debug().Msgf("failed to get worktree: %v", err)
		return defaultPredicate
	}

	gitIndex, err := repo.Storer.Index()
	if err != nil {
		fw.logger.Debug().Msgf("failed to get git index: %v", err)
		return defaultPredicate
	}

	repoRoot, err := matchingRepositoryRoot(fw.path, worktree.Filesystem.Root())
	if err != nil {
		fw.logger.Debug().Msgf("failed to resolve git repository root: %v", err)
		return defaultPredicate
	}

	trackedFiles := make(map[string]bool, len(gitIndex.Entries))
	for _, entry := range gitIndex.Entries {
		trackedFiles[entry.Name] = true
	}

	return func(file, target string, isFolder bool) bool {
		normalizedPath := filepath.ToSlash(target)
		relativePath, err := filepath.Rel(repoRoot, file)
		if err != nil {
			return allMatcher(normalizedPath, isFolder)
		}

		if trackedFiles[filepath.ToSlash(relativePath)] {
			return otherMatcher(normalizedPath, isFolder)
		}

		return allMatcher(normalizedPath, isFolder)
	}
}

// referenceFolders returns the folders between root and file, outermost first. They are prefixes of the
// slash path of file, not cleaned paths, as the folder pass sees them: "a/../b/x" has the folder "a/../b".
func referenceFolders(root, file string) []string {
	rel, err := filepath.Rel(root, file)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil
	}
	slashFile := filepath.ToSlash(file)
	rest, ok := strings.CutPrefix(slashFile, folderRootPrefix(root))
	if !ok {
		return nil
	}
	var folders []string
	for i := 1; i < len(rest); i++ {
		if rest[i] == '/' {
			folders = append(folders, slashFile[:len(slashFile)-len(rest)+i])
		}
	}
	return folders
}

// referenceInExcludedFolder reports whether the rules match a folder between root and file: git never
// re-includes a file inside an excluded folder.
func referenceInExcludedFolder(root, file string, isExcluded func(file, target string, isFolder bool) bool) bool {
	return slices.ContainsFunc(referenceFolders(root, file), func(folder string) bool { return isExcluded(file, folder, true) })
}

// referenceFilteredFiles returns the files the old full match keeps, in order, minus symlinks and files inside a
// symlinked folder. With FF_FILE_FILTER_GIT_SEMANTICS it also drops the other deliberate differences: files inside
// a folder below the filter's path that the rules match, and paths with a .git element.
func (fw *FileFilter) referenceFilteredFiles(files []string, globs []string) []string {
	// GetRules returns plain globs, so restore their marks as GetFilteredFiles does, or the reference would miss exact semantics.
	isExcluded := fw.referenceExclusionPredicate(fw.marks.restore(globs))
	gitSemantics := fw.gitSemantics()
	var kept []string
	for _, file := range files {
		if isExcluded(file, file, false) {
			continue
		}
		if referenceIsLinked(fw.path, file) {
			continue
		}
		if gitSemantics && (referenceInExcludedFolder(fw.path, file, isExcluded) || referenceInGitFolder(file)) {
			continue
		}
		kept = append(kept, file)
	}
	return kept
}

func referenceInGitFolder(file string) bool {
	return slices.Contains(strings.Split(filepath.ToSlash(file), "/"), ".git")
}

// referenceIsLinked reports whether file, or a folder between root and file, is a symlink.
func referenceIsLinked(root, file string) bool {
	for _, path := range append(referenceFolders(root, file), file) {
		if info, err := os.Lstat(path); err == nil && info.Mode()&fs.ModeSymlink != 0 {
			return true
		}
	}
	return false
}

// referenceMatcher reports whether globs ignore a path, or a folder when isFolder is true, with the semantics of
// go-gitignore: the last glob that matches decides, and a negated glob re-includes. A folder-only glob never matches
// a file. It runs every glob's expression from globRegexp on the path, without the scope and literal shortcuts
// scopedMatcher takes, so tests can use it to check those shortcuts.
func referenceMatcher(globs []string) func(path string, isFolder bool) bool {
	type rule struct {
		expr       *regexp.Regexp
		negated    bool
		folderOnly bool
	}
	var rules []rule
	for _, glob := range globs {
		rest, exact, folderOnly := cutGlobMark(glob)
		expr, negated := globRegexp(rest)
		if exact {
			expr = exactExpr(expr)
		}
		if compiled, err := regexp.Compile(expr); expr != "" && err == nil {
			rules = append(rules, rule{compiled, negated, folderOnly})
		}
	}
	return func(path string, isFolder bool) bool {
		path = filepath.ToSlash(path)
		for i := len(rules) - 1; i >= 0; i-- {
			if rules[i].folderOnly && !isFolder {
				continue
			}
			if rules[i].expr.MatchString(path) {
				return !rules[i].negated
			}
		}
		return false
	}
}

func filesChannel(files []string) chan string {
	ch := make(chan string, len(files))
	for _, file := range files {
		ch <- file
	}
	close(ch)
	return ch
}
