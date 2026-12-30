package machinecredential

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"runtime"
	"strconv"

	"github.com/snyk/go-application-framework/internal/fileperms"
)

// Enrollment writes the system scope file under SystemEnrollBaseDir and checks it with SystemEnrollTrust. Tests
// replace both so they run unprivileged against a temporary directory.
var (
	SystemEnrollBaseDir = SystemBaseDir
	SystemEnrollTrust   []SystemReaderOption
)

// checkSystemFileJSON accepts a missing or blank file and a JSON object, the files the storage can write to, and
// empties a whitespace-only file, which the storage cannot parse. The caller holds the file's lock.
func checkSystemFileJSON(path string) error {
	content, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(content)) == 0 {
		if len(content) > 0 {
			return os.Truncate(path, 0)
		}
		return nil
	}
	var doc map[string]any
	if err = json.Unmarshal(content, &doc); err != nil {
		return fmt.Errorf("%s is not valid JSON: %w", path, err)
	}
	return nil
}

func lookupGroupID(group string) (int, error) {
	if runtime.GOOS == "windows" {
		return 0, errors.New("group restriction is only supported on Unix systems")
	}
	found, err := user.LookupGroup(group)
	var unknown user.UnknownGroupError
	if errors.As(err, &unknown) {
		if id, parseErr := strconv.Atoi(group); parseErr == nil && id >= 0 && strconv.Itoa(id) == group {
			found, err = user.LookupGroupId(group)
		}
	}
	if err != nil {
		return 0, fmt.Errorf("cannot resolve group %q: %w", group, err)
	}
	gid, err := strconv.Atoi(found.Gid)
	if err != nil || gid < 0 {
		return 0, fmt.Errorf("cannot parse group id for group %q", group)
	}
	return gid, nil
}

// ensureSystemDirs creates missing system directories and sets 0755 on newly created ones
// so a restrictive root umask does not block local users from traversing them.
func ensureSystemDirs(dirs []string) error {
	var created []string
	for _, dir := range dirs {
		err := os.Mkdir(dir, fileperms.FILEPERM_755)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err == nil {
			created = append(created, dir)
			if runtime.GOOS != "windows" {
				err = os.Chmod(dir, fileperms.FILEPERM_755)
			}
		}
		if err != nil {
			for i := len(created) - 1; i >= 0; i-- {
				_ = os.Remove(created[i])
			}
			return err
		}
	}
	return nil
}
