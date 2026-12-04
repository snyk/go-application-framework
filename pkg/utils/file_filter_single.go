package utils

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// IsFileAllowed reports whether the rules allow the file at the FileFilter's path, without walking a folder.
// The rule files named in ruleFiles apply from the file's folder up to and including the boundary. With projectRoot,
// which must contain the file, the boundary is projectRoot, as for the path of a folder scan, and a .git below it
// does not bound the rules. Without projectRoot, it is the folder that contains .git, or the file's folder without a
// .git. As in GetRules, a name that is not a plain file name never matches, and the default rules and options apply.
// Nearer rules take precedence and globs come first, as with GetFilteredFiles. With
// FF_GITIGNORE_RESPECT_TRACKED_FILES, .gitignore rules read the git index, also of a repository above projectRoot.
//
// The path and projectRoot are made absolute, resolving ".." lexically. A path that is a symlink returns a catalog
// validation error wrapping a *SymlinkError, rule files that are symlinks are skipped, and a file below a symlinked
// folder below the boundary is not allowed. The boundary and the folders above it may be symlinks, which without
// projectRoot or .git means every folder in the file's path. projectRoot may name the project through a symlink that
// the file's path does not use, or the other way round, as long as both name the same folder. Skipped symlinks are reported on every call, see
// WithSkippedPathHandler. It returns an error if the path cannot be stat'ed, is a directory or is not inside
// projectRoot, or if a rule file cannot be read.
func (fw *FileFilter) IsFileAllowed(projectRoot string, ruleFiles []string, globs []string) (bool, error) {
	defer fw.flushSkippedSymlinkCount()
	file, err := filepath.Abs(fw.path)
	if err != nil {
		return false, err
	}
	if err = checkNotSymlink(file); err != nil {
		fw.reportSkippedSymlink(file)
		return false, err
	}
	info, err := os.Lstat(file)
	if err != nil {
		return false, err
	}
	if info.IsDir() {
		return false, fmt.Errorf("%s is a directory, not a file", fw.path)
	}
	if projectRoot, err = absProjectRoot(projectRoot, filepath.Dir(file)); err != nil {
		return false, err
	}
	root, dirs := ruleFolders(filepath.Dir(file), projectRoot)
	rootIndex, names := slices.Index(dirs, root), slices.Sorted(slices.Values(ruleFiles))
	names = slices.DeleteFunc(names, func(name string) bool { return filepath.Base(name) != name })
	var ruleFilePaths []string
	for i, dir := range dirs {
		if i > rootIndex && isSymlink(dir) {
			fw.reportSkippedSymlink(dir)
			return false, nil
		}
		for _, name := range names {
			candidate := filepath.Join(dir, name)
			ruleInfo, statErr := os.Lstat(candidate)
			if statErr != nil {
				continue
			}
			switch {
			case ruleInfo.Mode()&os.ModeSymlink != 0:
				fw.reportSkippedSymlink(candidate)
			case ruleInfo.Mode().IsRegular():
				ruleFilePaths = append(ruleFilePaths, candidate)
			}
		}
	}
	fileRules, err := fw.buildGlobs(ruleFilePaths)
	if err != nil {
		return false, err
	}
	return !fw.newFolderExclusions(root, slices.Concat(globs, fw.defaultRules, fileRules)).isExcluded(file), nil
}

// absProjectRoot returns projectRoot made absolute, or "" if it is empty, and an error if it does not contain dir.
// If dir is not below projectRoot by name, the nearest folder above dir that is the same folder as projectRoot is
// returned instead, so that the boundary matches the spelling of dir, as when one of them goes through a symlink.
func absProjectRoot(projectRoot, dir string) (string, error) {
	if projectRoot == "" {
		return "", nil
	}
	projectRoot, err := filepath.Abs(projectRoot)
	if err != nil {
		return "", err
	}
	if isBelow(projectRoot, dir) {
		return projectRoot, nil
	}
	if rootInfo, err := os.Stat(projectRoot); err == nil && rootInfo.IsDir() {
		for current := dir; ; current = filepath.Dir(current) {
			if info, err := os.Stat(current); err == nil && os.SameFile(rootInfo, info) {
				return current, nil
			}
			if filepath.Dir(current) == current {
				break
			}
		}
	}
	return "", fmt.Errorf("the folder %s is not inside the project root %s", dir, projectRoot)
}

func isBelow(root, dir string) bool {
	rel, err := filepath.Rel(root, dir)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// ruleFolders returns the folder that bounds the rules of dir, which is projectRoot or, without it, the folder
// containing .git, and the folders from the outermost one that applies to dir. Without a boundary, both are dir.
func ruleFolders(dir, projectRoot string) (root string, dirs []string) {
	for current := dir; ; current = filepath.Dir(current) {
		dirs = append(dirs, current)
		if isRuleBoundary(current, projectRoot) {
			slices.Reverse(dirs)
			return current, dirs
		}
		if filepath.Dir(current) == current {
			return dir, []string{dir}
		}
	}
}

// isRuleBoundary compares with filepath.Rel, as absProjectRoot does, so that both agree where the OS ignores case.
func isRuleBoundary(dir, projectRoot string) bool {
	if projectRoot != "" {
		rel, err := filepath.Rel(dir, projectRoot)
		return err == nil && rel == "."
	}
	_, err := os.Lstat(filepath.Join(dir, gitFolderName))
	return err == nil
}
