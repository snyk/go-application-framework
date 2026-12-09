package utils

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/snyk/error-catalog-golang-public/cli"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
)

// symlinkError reports that Path is a symbolic link.
type symlinkError struct{ Path string }

func (e *symlinkError) Error() string {
	return fmt.Sprintf("%s is a symbolic link. Snyk does not follow symbolic links; pass the real path instead.", e.Path)
}

// checkNotSymlink returns a catalog validation error wrapping *symlinkError if path's final element is a symlink
// (ignoring trailing separators/".", unstatable paths, symlinked parents, and Windows junctions).
func checkNotSymlink(path string) error {
	if isSymlink(trimTrailingElements(path)) {
		cause := &symlinkError{Path: path}
		return cli.NewValidationFailureError(cause.Error(), snyk_errors.WithMeta("path", path), snyk_errors.WithCause(cause))
	}
	return nil
}

// trimTrailingElements strips trailing separators and "." elements so Lstat checks the symlink itself.
// ".." is kept; a filesystem root retains one separator.
func trimTrailingElements(path string) string {
	separators := "/"
	if filepath.Separator != '/' {
		separators += string(filepath.Separator)
	}
	volume := filepath.VolumeName(path)
	rest := path[len(volume):]
	for {
		trimmed := strings.TrimRight(rest, separators)
		if trimmed == "" {
			return volume + rest[:min(1, len(rest))]
		}
		i := strings.LastIndexAny(trimmed, separators)
		if i < 0 || trimmed[i+1:] != "." {
			return volume + trimmed
		}
		rest = trimmed[:i+1]
	}
}
