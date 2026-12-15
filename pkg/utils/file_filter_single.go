package utils

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/snyk/error-catalog-golang-public/cli"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
)

// IsFileAllowed reports whether the rules allow the file at filePath, without walking a folder.
// The rule files named in ruleFiles apply from the file's folder up to and including the boundary. When the
// FileFilter's path is non-empty, it is used as the project root and boundary, which must contain filePath, and a
// .git below it does not bound the rules. When the FileFilter's path is empty, the boundary is the folder that
// contains .git, or the file's folder without a .git. As in GetRules, a name that is not a plain file name never
// matches. Extra exclude patterns in globs are evaluated before default rules and ruleFiles, so later and nearer
// rules take precedence, as with GetFilteredFiles. With FF_GITIGNORE_RESPECT_TRACKED_FILES, .gitignore rules read
// the git index, also of a repository above the project root.
//
// filePath and the FileFilter's path are made absolute, resolving ".." lexically. Unless
// FF_FILE_FILTER_LEGACY_BEHAVIOUR is enabled, a symlink filePath returns a catalog validation error (SNYK-CLI-0010),
// a ".." that traverses back through a symlinked folder is not allowed, rule files that are symlinks are skipped,
// and a file below a symlinked folder below the boundary is not allowed.
// The boundary and the folders above it may be symlinks, which without a project root or .git means every folder in
// the file's path. The FileFilter's path may name the project through a symlink that filePath does not use, or the
// other way round, as long as both name the same folder. Skipped symlinks are logged and counted by WithMetrics on
// every call. It returns an error if filePath is empty, cannot be stat'ed, is a directory, or is not inside the
// FileFilter's path, or if a rule file cannot be stat'ed or read.
//
//nolint:misspell // matches backend feature flag name
func (fw *FileFilter) IsFileAllowed(filePath string, ruleFiles []string, globs []string) (bool, error) {
	if filePath == "" {
		return false, fmt.Errorf("file path must not be empty")
	}
	skips := &skippedSymlinks{fw: fw}
	defer skips.flush()
	legacyBehaviour := fw.legacyBehaviour()
	if !legacyBehaviour {
		sym, err := symlinkBeforeDotDot(filePath)
		if err != nil {
			return false, err
		}
		if sym != "" {
			skips.report(sym)
			return false, nil
		}
	}
	file, err := filepath.Abs(filePath)
	if err != nil {
		return false, err
	}
	stat := os.Lstat
	if legacyBehaviour {
		stat = os.Stat
	}
	info, err := stat(file)
	if err != nil {
		return false, err
	}
	if !legacyBehaviour && info.Mode()&os.ModeSymlink != 0 {
		skips.report(file)
		cause := &symlinkError{Path: file}
		return false, cli.NewValidationFailureError(cause.Error(), snyk_errors.WithMeta("path", file), snyk_errors.WithCause(cause))
	}
	if info.IsDir() {
		return false, fmt.Errorf("%s is a directory, not a file", filePath)
	}
	projectRoot, err := absProjectRoot(fw.path, filepath.Dir(file))
	if err != nil {
		return false, err
	}
	root, dirs := ruleFolders(filepath.Dir(file), projectRoot, legacyBehaviour)
	ruleFilePaths, ok, err := fw.collectRuleFiles(dirs, ruleFiles, legacyBehaviour, skips)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}
	fileRules, err := fw.buildGlobs(ruleFilePaths)
	if err != nil {
		return false, err
	}
	return !fw.newFolderExclusions(root, slices.Concat(globs, fw.defaultRules, fileRules)).isExcluded(file), nil
}

// symlinkBeforeDotDot reports the first symlinked directory prefix popped by a ".." segment in filePath,
// because the OS resolves symlinks before ".." whereas filepath.Abs cleans ".." lexically.
func symlinkBeforeDotDot(filePath string) (string, error) {
	if !strings.Contains(filePath, "..") {
		return "", nil
	}
	raw := filePath
	if !filepath.IsAbs(raw) {
		switch vol := filepath.VolumeName(raw); {
		case vol != "":
			base, err := filepath.Abs(vol)
			if err != nil {
				return "", err
			}
			raw = base + string(filepath.Separator) + raw[len(vol):]
		case strings.HasPrefix(filepath.ToSlash(raw), "/"):
			wd, err := os.Getwd()
			if err != nil {
				return "", err
			}
			raw = filepath.VolumeName(wd) + raw
		default:
			wd, err := os.Getwd()
			if err != nil {
				return "", err
			}
			raw = wd + string(filepath.Separator) + raw
		}
	}
	vol := filepath.VolumeName(raw)
	slashRest := filepath.ToSlash(raw[len(vol):])
	slashPrefix := ""
	if strings.HasPrefix(slashRest, "/") {
		slashPrefix = string(filepath.Separator)
	}
	var stack []string
	for _, seg := range strings.Split(slashRest, "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(stack) == 0 {
				continue
			}
			prefix := vol + slashPrefix + filepath.Join(stack...)
			info, err := os.Lstat(prefix)
			if err != nil {
				return "", err
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return prefix, nil
			}
			stack = stack[:len(stack)-1]
		default:
			stack = append(stack, seg)
		}
	}
	return "", nil
}

// collectRuleFiles gathers readable rule files across dirs (starting at the boundary). It returns ok=false when
// legacyBehaviour is false and a folder below the boundary is a symlink. Non-fs.ErrNotExist stat errors on
// candidate rule files are returned.
func (fw *FileFilter) collectRuleFiles(dirs []string, ruleFiles []string, legacyBehaviour bool, skips *skippedSymlinks) ([]string, bool, error) {
	stat := os.Lstat
	if legacyBehaviour {
		stat = os.Stat
	}
	names := slices.Compact(slices.Sorted(slices.Values(ruleFiles)))
	names = slices.DeleteFunc(names, func(name string) bool {
		return name == "." || name == ".." || name == string(filepath.Separator) || filepath.Base(name) != name
	})
	var ruleFilePaths []string
	for i, dir := range dirs {
		if !legacyBehaviour && i > 0 {
			dirInfo, statErr := os.Lstat(dir)
			if statErr != nil {
				return nil, false, statErr
			}
			if dirInfo.Mode()&os.ModeSymlink != 0 {
				skips.report(dir)
				return nil, false, nil
			}
		}
		for _, name := range names {
			candidate := filepath.Join(dir, name)
			ruleInfo, statErr := stat(candidate)
			if statErr != nil {
				if errors.Is(statErr, fs.ErrNotExist) {
					continue
				}
				return nil, false, statErr
			}
			switch {
			case ruleInfo.Mode()&os.ModeSymlink != 0:
				skips.report(candidate)
			case ruleInfo.Mode().IsRegular():
				ruleFilePaths = append(ruleFilePaths, candidate)
			}
		}
	}
	return ruleFilePaths, true, nil
}

// absProjectRoot returns projectRoot made absolute, or "" if it is empty, and an error if it does not contain dir.
// If dir is not below projectRoot by name, the outermost folder at or above dir that is the same folder as projectRoot
// is returned instead, so that the boundary matches the spelling of dir, as when one of them goes through a symlink.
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
		var matched string
		for current := dir; ; current = filepath.Dir(current) {
			if info, err := os.Stat(current); err == nil && os.SameFile(rootInfo, info) {
				matched = current
			}
			if filepath.Dir(current) == current {
				break
			}
		}
		if matched != "" {
			return matched, nil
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
// Without projectRoot or legacyBehaviour, a .git reached through a symlink below an outer repository does not stop
// the walk, so the symlink stays below the returned boundary for collectRuleFiles to reject.
func ruleFolders(dir, projectRoot string, legacyBehaviour bool) (root string, dirs []string) {
	boundary := -1
	symlinkSinceBoundary := false
	for current := dir; ; current = filepath.Dir(current) {
		dirs = append(dirs, current)
		if isRuleBoundary(current, projectRoot) {
			if projectRoot != "" || legacyBehaviour {
				slices.Reverse(dirs)
				return current, dirs
			}
			if boundary < 0 || symlinkSinceBoundary {
				boundary = len(dirs) - 1
				symlinkSinceBoundary = false
			}
		}
		if boundary >= 0 && isSymlink(current) {
			symlinkSinceBoundary = true
		}
		if filepath.Dir(current) == current {
			if boundary < 0 {
				return dir, []string{dir}
			}
			dirs = dirs[:boundary+1]
			slices.Reverse(dirs)
			return dirs[0], dirs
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

// symlinkError reports that Path is a symbolic link.
type symlinkError struct{ Path string }

func (e *symlinkError) Error() string {
	return fmt.Sprintf("%s is a symbolic link. Snyk does not follow symbolic links; pass the real path instead.", e.Path)
}

// skippedSymlinks counts the symlinks one IsFileAllowed call skips, so the metric is added once per call.
type skippedSymlinks struct {
	fw    *FileFilter
	count int
}

func (s *skippedSymlinks) report(path string) {
	s.fw.logSkippedSymlink(path)
	if s.fw.metrics.IsRecording() {
		s.count++
	}
}

func (s *skippedSymlinks) flush() {
	if s.count > 0 {
		s.fw.metrics.AddToSum(buildMetricKey(s.fw.metricVariant(), metricSkippedSymlinkCount), s.count)
	}
}
