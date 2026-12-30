//go:build linux || darwin

package signingd

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/signingwire"
)

// maxKeyFileBytes caps the key file read. A key file is a few kilobytes.
const maxKeyFileBytes = 64 * 1024

// FileStore reads the identity and key from a JSON file. The file must be a regular file owned by
// ownerUID with mode 0600.
type FileStore struct {
	path     string
	ownerUID uint32
	// read replaces the bounded file read in tests.
	read func(*os.File) ([]byte, error)
}

// NewFileStore returns a FileStore for the key file at path.
func NewFileStore(path string, ownerUID uint32) *FileStore {
	return &FileStore{path: path, ownerUID: ownerUID}
}

// keyFile is the key file envelope. Its credential fields are the stored format's fields; version and
// token_urls are the only additions. Unknown fields are ignored, as before.
type keyFile struct {
	Version int `json:"version"`
	machinecredential.StoredFields
	TokenURLs []string `json:"token_urls"`
}

// Load implements KeyStore. The file is opened without following a symbolic link and without blocking on a
// special file. The owner, mode and size checks run on that descriptor, and the same descriptor is read, so
// the file that is checked is the file that is used. Errors other than a missing file carry fixed text: they
// are never shown to clients, and the file contents are never echoed.
func (s *FileStore) Load(ctx context.Context) (machinecredential.Credential, []string, error) {
	if ctx.Err() != nil {
		return machinecredential.Credential{}, nil, errors.New("key file read was canceled")
	}
	type result struct {
		credential machinecredential.Credential
		audiences  []string
		err        error
	}
	// The read runs in its own goroutine so a read that does not return cannot hold the caller past ctx. That
	// goroutine owns the descriptor and closes it when the read returns, so nothing is leaked.
	done := make(chan result, 1)
	go func() {
		defer func() {
			if recover() != nil {
				done <- result{err: errors.New("key file cannot be read")}
			}
		}()
		credential, audiences, err := s.load()
		done <- result{credential, audiences, err}
	}()
	select {
	case r := <-done:
		return r.credential, r.audiences, r.err
	case <-ctx.Done():
		return machinecredential.Credential{}, nil, errors.New("key file read was canceled")
	}
}

// load opens, checks and parses the key file. It does not take a context; Load bounds it.
func (s *FileStore) load() (machinecredential.Credential, []string, error) {
	handle, err := os.OpenFile(s.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return machinecredential.Credential{}, nil, ErrNotEnrolled
	}
	if err != nil {
		return machinecredential.Credential{}, nil, errors.New("key file cannot be read")
	}
	defer func() { _ = handle.Close() }()

	info, err := handle.Stat()
	if err != nil {
		return machinecredential.Credential{}, nil, errors.New("key file cannot be read")
	}
	if err = checkKeyFileInfo(info, s.ownerUID); err != nil {
		return machinecredential.Credential{}, nil, err
	}
	if info.Size() > maxKeyFileBytes {
		return machinecredential.Credential{}, nil, errors.New("key file is too large")
	}

	readFile := s.read
	if readFile == nil {
		readFile = func(f *os.File) ([]byte, error) { return io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1)) }
	}
	data, err := readFile(handle)
	if err != nil {
		return machinecredential.Credential{}, nil, errors.New("key file cannot be read")
	}
	if len(data) > maxKeyFileBytes {
		return machinecredential.Credential{}, nil, errors.New("key file is too large")
	}
	var file keyFile
	if err = json.Unmarshal(data, &file); err != nil {
		return machinecredential.Credential{}, nil, errors.New("key file is not valid JSON")
	}
	if file.Version != 1 {
		return machinecredential.Credential{}, nil, errors.New("key file version is not supported")
	}
	if !signingwire.ValidClientID(file.ClientID) {
		return machinecredential.Credential{}, nil, errors.New("key file client id is not valid")
	}
	if err = validateTokenURLs(file.TokenURLs); err != nil {
		return machinecredential.Credential{}, nil, err
	}
	key, err := file.ParseKey()
	if err != nil {
		return machinecredential.Credential{}, nil, errors.New("key file holds no usable key")
	}
	return machinecredential.Credential{ClientID: file.ClientID, Key: key}, file.TokenURLs, nil
}

// validateTokenURLs checks that each allowlist entry is an absolute https URL with no whitespace or
// control characters. Entries are matched byte for byte, so nothing is normalised here.
func validateTokenURLs(entries []string) error {
	for _, entry := range entries {
		if !strings.HasPrefix(entry, "https://") {
			return errors.New("token URL must start with https://")
		}
		for _, r := range entry {
			if r <= ' ' || r == 0x7f {
				return errors.New("token URL contains whitespace or a control character")
			}
		}
	}
	return nil
}
