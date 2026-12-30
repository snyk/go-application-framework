package systemscope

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
	"sync"

	"github.com/snyk/go-application-framework/internal/fileperms"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

var errSystemFileNotJSON = errors.New("the file is not a JSON object")

// systemFile is the JsonStorage of one system scope file.
type systemFile struct {
	*configuration.JsonStorage
	path string
}

// Get returns the value of key in the file: nil for a missing or blank file or a missing key, an error for a file
// that is not a JSON object. It neither changes the file mode nor creates the lock file.
func (f *systemFile) Get(key string) (any, error) {
	content, err := os.ReadFile(f.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil //nolint:nilnil // no file is no value
	}
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(content)) == 0 {
		return nil, nil //nolint:nilnil // a blank file is no value
	}
	var doc map[string]any
	if json.Unmarshal(content, &doc) != nil || doc == nil {
		return nil, errSystemFileNotJSON
	}
	return doc[key], nil
}

// systemFileKey names a system scope file and the access a write gives it. A JsonStorage keeps its options for its
// lifetime, so each access has its own; the file lock still excludes them from each other.
type systemFileKey struct {
	path  string
	mode  fs.FileMode
	group int
}

// systemFileKeyOf returns the key of path written with group: mode 0640 and group when it is set, otherwise mode 0644
// and the effective group.
func systemFileKeyOf(path, group string) (systemFileKey, error) {
	if group == "" {
		return defaultSystemFileKey(path), nil
	}
	gid, err := lookupGroupID(group)
	if err != nil {
		return systemFileKey{}, err
	}
	return systemFileKey{path: path, mode: fileperms.FILEPERM_640, group: gid}, nil
}

func defaultSystemFileKey(path string) systemFileKey {
	return systemFileKey{path: path, mode: fileperms.FILEPERM_644, group: defaultSystemFileGroup()}
}

// systemFiles is shared by every copy of a router, so that the copies serialize on one in-process lock per file.
type systemFiles struct {
	mu    sync.Mutex
	byKey map[systemFileKey]*systemFile
}

func (s *systemFiles) get(key systemFileKey) *systemFile {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, ok := s.byKey[key]
	if !ok {
		opts := []configuration.JsonOption{configuration.WithFileMode(key.mode)}
		if key.group >= 0 {
			opts = append(opts, configuration.WithFileGroup(key.group))
		}
		file = &systemFile{JsonStorage: configuration.NewJsonStorage(key.path, opts...), path: key.path}
		s.byKey[key] = file
	}
	return file
}

// checkFileJSON accepts a missing or blank file and a JSON object, the files the storage can write to, and
// empties a whitespace-only file, which the storage cannot parse. The caller holds the file's lock.
func checkFileJSON(path string) error {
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

// ensureDirs creates missing system directories and sets 0755 on newly created ones
// so a restrictive root umask does not block local users from traversing them.
func ensureDirs(dirs []string) error {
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
