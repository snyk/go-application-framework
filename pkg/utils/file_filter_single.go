package utils

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// IsFileAllowed reports whether the rules allow the file at the FileFilter's path, without walking a folder.
// The rule files named in ruleFiles apply from the file's folder up to the folder that contains .git, or only in
// the file's folder without a .git. As in GetRules, a name that is not a plain file name never matches, and the
// default rules and options apply. Nearer rules take precedence and globs come first, as with GetFilteredFiles.
//
// The rule files named in ruleFiles apply from the file's folder and every folder above it, up to and including
// the boundary: the nearer of the folder that contains .git and projectRoot. projectRoot is where the project
// starts, like the path of a folder scan, so the rules of a folder above it never apply. It must contain the file.
// If it is empty and there is no .git, only the file's folder applies, and a rule file in a folder above, such as the
// project's root .snyk, is not applied. Rules nearer to the file take precedence; globs come first, as with
// GetFilteredFiles. WithConfig flags, WithDotSnykSections and the default rules apply as in GetRules.
// FF_GITIGNORE_RESPECT_TRACKED_FILES makes a call with .gitignore rules open the repository and read the git index.
//
// Symlinks are never followed. A path that is itself a symlink, also a broken one, returns a catalog validation error
// wrapping a *SymlinkError with its absolute path. Rule files that are symlinks or not regular files are skipped. The
// boundary folder, or the file's own folder without a .git or projectRoot, and the folders above it may be symlinks,
// although GetFilteredFiles would reject such a root; a symlinked projectRoot, or one that contains .git, is a
// boundary itself, so its files are judged by its rules. A file below a symlinked folder below the boundary is not
// allowed. Skipped symlinks are logged and counted by WithMetrics on every call. The path is made absolute first,
// resolving ".." lexically, as is projectRoot. It returns an error if the path cannot be stat'ed, is a directory or is
// not inside projectRoot, or if a rule file cannot be read.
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
	if projectRoot, err = absProjectRoot(projectRoot, file); err != nil {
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

// absProjectRoot returns projectRoot made absolute, or "" if it is empty, and an error if it does not contain file.
func absProjectRoot(projectRoot, file string) (string, error) {
	if projectRoot == "" {
		return "", nil
	}
	projectRoot, err := filepath.Abs(projectRoot)
	if err != nil {
		return "", err
	}
	if rel, err := filepath.Rel(projectRoot, file); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%s is not inside the project root %s", file, projectRoot)
	}
	return projectRoot, nil
}

// ruleFolders returns the folder that bounds the rules of dir, which is the nearer of the folder containing .git and
// projectRoot, and the folders from the outermost one that applies to dir. Without either, both are dir.
func ruleFolders(dir, projectRoot string) (root string, dirs []string) {
	for current := dir; ; current = filepath.Dir(current) {
		dirs = append(dirs, current)
		_, err := os.Lstat(filepath.Join(current, gitFolderName))
		if err == nil || current == projectRoot {
			slices.Reverse(dirs)
			return current, dirs
		}
		if filepath.Dir(current) == current {
			return dir, []string{dir}
		}
	}
}
