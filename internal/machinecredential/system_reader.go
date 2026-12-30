package machinecredential

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/rs/zerolog"
)

// maxSystemFileSize bounds how much of a system scope file is read. A credential is well under 1 KiB.
const maxSystemFileSize = 16 * 1024

var errSystemScopeUnsupported = errors.New("the system scope is not supported on this platform")

var errSystemFileNotJSON = errors.New("the file is not a JSON object")

type systemReader struct {
	logger    *zerolog.Logger
	ownerUID  uint32
	trustRoot string
	readFile  func(path, baseDir string, ownerUID uint32, trustRoot string) ([]byte, error)
}

// SystemReaderOption changes what the trust check of the system scope reader expects.
type SystemReaderOption func(*systemReader)

// WithTrustedOwner expects uid, instead of root, to own the file and its directories. It exists for tests, which
// cannot create files owned by root.
func WithTrustedOwner(uid uint32) SystemReaderOption {
	return func(r *systemReader) { r.ownerUID = uid }
}

// WithTrustRoot stops the directory check at dir instead of "/". It exists for tests, whose temporary directory
// sits below directories they do not own.
func WithTrustRoot(dir string) SystemReaderOption {
	return func(r *systemReader) { r.trustRoot = dir }
}

func newSystemReader(logger *zerolog.Logger, opts ...SystemReaderOption) *systemReader {
	if logger == nil {
		nop := zerolog.Nop()
		logger = &nop
	}
	r := &systemReader{logger: logger, trustRoot: "/", readFile: readTrustedFile}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

// read returns the settings of the trusted file at path under baseDir. A missing file and a blank file give no
// settings. A file that cannot be read, fails the trust check or is not a JSON object is an error, which does not
// repeat the content.
func (r *systemReader) read(path, baseDir string) (map[string]any, error) {
	content, err := r.readFile(path, filepath.Clean(baseDir), r.ownerUID, r.trustRoot)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, errSystemScopeUnsupported):
		return map[string]any{}, nil
	case err != nil:
		// the directory checks run first, so an untrusted directory without the file must not fail every request
		if _, statErr := os.Lstat(path); errors.Is(statErr, fs.ErrNotExist) {
			return map[string]any{}, nil
		}
		return nil, err
	}
	if len(bytes.TrimSpace(content)) == 0 {
		return map[string]any{}, nil
	}
	var doc map[string]any
	if json.Unmarshal(content, &doc) != nil || doc == nil {
		return nil, errSystemFileNotJSON
	}
	return doc, nil
}
