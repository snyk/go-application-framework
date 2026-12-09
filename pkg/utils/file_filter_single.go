package utils

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// IsFileAllowed reports whether the rules allow the file at filePath, without walking a folder.
// The FileFilter's path is ignored; only its options, configuration, logger, and metrics apply.
// The rule files named in ruleFiles apply from the file's folder up to the folder that contains .git, or only in
// the file's folder without a .git. As in GetRules, a name that is not a plain file name never matches.
// Extra exclude patterns in globs are evaluated before default rules and ruleFiles, so later and nearer rules
// take precedence, as with GetFilteredFiles.
//
// filePath is made absolute, resolving ".." lexically. Unless configuration.FLAG_FOLLOW_SYMLINKS is true, a symlink
// returns a catalog validation error (SNYK-CLI-0010), rule files that are symlinks are skipped, and a file below a
// symlinked folder below the boundary is not allowed.
// The boundary and the folders above it may be symlinks, which without a .git means every folder in the file's path.
// Skipped symlinks are logged and counted by WithMetrics on every call. It returns an error if filePath is empty,
// cannot be stat'ed, or is a directory, or if a rule file cannot be read.
func (fw *FileFilter) IsFileAllowed(filePath string, ruleFiles []string, globs []string) (bool, error) {
	if filePath == "" {
		return false, fmt.Errorf("file path must not be empty")
	}
	defer fw.flushSkippedSymlinkCount()
	file, err := filepath.Abs(filePath)
	if err != nil {
		return false, err
	}
	followSymlinks := fw.followSymlinks()
	stat := os.Lstat
	if followSymlinks {
		stat = os.Stat
	} else if err = checkNotSymlink(file); err != nil {
		fw.reportSkippedSymlink(file)
		return false, err
	}
	info, err := stat(file)
	if err != nil {
		return false, err
	}
	if info.IsDir() {
		return false, fmt.Errorf("%s is a directory, not a file", filePath)
	}
	root, dirs := ruleFolders(filepath.Dir(file))
	ruleFilePaths, ok := fw.collectRuleFiles(dirs, slices.Index(dirs, root), ruleFiles, followSymlinks)
	if !ok {
		return false, nil
	}
	fileRules, err := fw.buildGlobs(ruleFilePaths)
	if err != nil {
		return false, err
	}
	return !fw.newFolderExclusions(root, slices.Concat(globs, fw.defaultRules, fileRules)).isExcluded(file), nil
}

// collectRuleFiles gathers readable rule files across dirs. It returns ok=false when followSymlinks is false
// and a folder below the boundary is a symlink.
func (fw *FileFilter) collectRuleFiles(dirs []string, rootIndex int, ruleFiles []string, followSymlinks bool) ([]string, bool) {
	stat := os.Lstat
	if followSymlinks {
		stat = os.Stat
	}
	names := slices.Sorted(slices.Values(ruleFiles))
	names = slices.DeleteFunc(names, func(name string) bool { return filepath.Base(name) != name })
	var ruleFilePaths []string
	for i, dir := range dirs {
		if !followSymlinks && i > rootIndex && isSymlink(dir) {
			fw.reportSkippedSymlink(dir)
			return nil, false
		}
		for _, name := range names {
			candidate := filepath.Join(dir, name)
			ruleInfo, statErr := stat(candidate)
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
	return ruleFilePaths, true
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
