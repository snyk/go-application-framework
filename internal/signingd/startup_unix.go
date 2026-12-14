//go:build linux || darwin

package signingd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/snyk/go-application-framework/internal/fileowner"
)

// checkMarkerOwner refuses to start unless the daemon's effective uid owns the marker. The marker is
// written by whoever manages the machine, so its owner is the only uid entitled to run the daemon.
func checkMarkerOwner(markerPath string, euid uint32) error {
	info, err := os.Lstat(markerPath)
	if err != nil {
		return errors.New("the marker cannot be checked, so the daemon does not start")
	}
	owner, ok := fileowner.Owner(info)
	if !ok || owner != euid {
		return errors.New("the daemon must run as the owner of the marker")
	}
	return nil
}

// checkKeyFile refuses to start unless the key file is a regular file, owned by the daemon's effective
// uid and readable and writable by that owner only.
func checkKeyFile(keyPath string, euid uint32) error {
	info, err := os.Lstat(keyPath)
	if err != nil {
		return errors.New("the key file cannot be checked, so the daemon does not start")
	}
	return checkKeyFileInfo(info, euid)
}

// checkKeyFileInfo applies the key file rules to an already-read stat record.
func checkKeyFileInfo(info fs.FileInfo, euid uint32) error {
	if !info.Mode().IsRegular() {
		return errors.New("the key file must be a regular file")
	}
	if info.Mode()&(fs.ModePerm|fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0o600 {
		return errors.New("the key file must have mode 0600")
	}
	owner, ok := fileowner.Owner(info)
	if !ok || owner != euid {
		return errors.New("the key file must be owned by the daemon's user")
	}
	return nil
}

// checkKeyDir refuses to start unless the directory of the key file is owned by the daemon's uid or by root,
// and is not writable by group or world. Anyone who can write the directory can replace the key file.
func checkKeyDir(keyPath string, euid uint32) error {
	info, err := os.Lstat(filepath.Dir(keyPath))
	if err != nil {
		return errors.New("the key directory cannot be checked, so the daemon does not start")
	}
	return checkKeyDirInfo(info, euid)
}

// checkKeyDirInfo applies the key directory rules to an already-read stat record.
func checkKeyDirInfo(info fs.FileInfo, euid uint32) error {
	if !info.IsDir() {
		return errors.New("the key directory must be a directory")
	}
	owner, ok := fileowner.Owner(info)
	if !ok || (owner != euid && owner != 0) {
		return errors.New("the key directory must be owned by the daemon's user or by root")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return errors.New("the key directory is group or world writable")
	}
	return nil
}

// CheckStartup returns an error unless the daemon may start: it runs as the owner of the marker, the key
// directory is owned by the daemon or root and not writable by others, and the key file is mode 0600 owned by
// the daemon's user and loads, which includes a valid client id. It binds nothing.
func CheckStartup(ctx context.Context, markerPath, keyPath string, euid uint32) error {
	if err := checkMarkerOwner(markerPath, euid); err != nil {
		return err
	}
	if err := checkKeyDir(keyPath, euid); err != nil {
		return err
	}
	if err := checkKeyFile(keyPath, euid); err != nil {
		return err
	}
	if _, _, err := NewFileStore(keyPath, euid).Load(ctx); err != nil {
		return fmt.Errorf("the key file is not usable: %w", err)
	}
	return nil
}
