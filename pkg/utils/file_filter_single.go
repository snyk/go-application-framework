package utils

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// IsFileAllowed reports whether the rules allow the file at the FileFilter's path, without walking a folder.
// The rule files named in ruleFiles apply from the file's folder up to the folder that contains .git, or only in
// the file's folder without a .git. As in GetRules, a name that is not a plain file name never matches, and the
// default rules and options apply. Nearer rules take precedence and globs come first, as with GetFilteredFiles.
//
// The path is made absolute, resolving ".." lexically. A path that is a symlink returns a catalog validation error
// wrapping a *SymlinkError, rule files that are symlinks are skipped, and a file below a symlinked folder below the
// boundary is not allowed. The boundary and the folders above it may be symlinks, which without a .git means every
// folder in the file's path. Skipped symlinks are reported on every call, see WithSkippedPathHandler. It returns an
// error if the path cannot be stat'ed or is a directory, or if a rule file cannot be read.
func (fw *FileFilter) IsFileAllowed(ruleFiles []string, globs []string) (bool, error) {
	defer fw.flushSkippedSymlinkCount()
	file, err := filepath.Abs(fw.path)
	if err != nil {
		return false, err
	}
	if err = CheckNotSymlink(file); err != nil {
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
	root, dirs := ruleFolders(filepath.Dir(file))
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

// ruleFolders returns the folder that bounds the rules of dir, which is the folder containing .git, and the folders
// from the outermost one that applies to dir. Without a .git, both are dir.
func ruleFolders(dir string) (root string, dirs []string) {
	for current := dir; ; current = filepath.Dir(current) {
		dirs = append(dirs, current)
		if _, err := os.Lstat(filepath.Join(current, gitFolderName)); err == nil {
			slices.Reverse(dirs)
			return current, dirs
		}
		if filepath.Dir(current) == current {
			return dir, []string{dir}
		}
	}
}
