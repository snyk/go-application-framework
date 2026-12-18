package machinecredential

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"

	"github.com/rs/zerolog"
)

// CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE holds the JSON encoded credential of a machine enrolled at system scope.
// Only the system storage that RegisterSystemCredential registers supplies it.
const CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE = "INTERNAL_SYSTEM_MACHINE_IDENTITY_STORAGE"

// maxSystemFileSize bounds how much of a system scope file is read. A credential is well under 1 KiB.
const maxSystemFileSize = 16 * 1024

var errSystemScopeUnsupported = errors.New("the system scope is not supported on this platform")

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

// read returns the system scope credential stored in the file at path under baseDir: the stored value of a trusted
// file, the raw text of a trusted file that is not JSON, so that loading it fails, and "" otherwise. A file that
// exists but fails the trust check is reported as a warning.
func (r *systemReader) read(path, baseDir string) string {
	content, err := r.readFile(path, filepath.Clean(baseDir), r.ownerUID, r.trustRoot)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, errSystemScopeUnsupported):
		return ""
	case err != nil:
		r.logger.Warn().Str("file", path).Err(err).Msg("ignoring the system scope machine credential")
		return ""
	}
	if len(bytes.TrimSpace(content)) == 0 {
		return ""
	}
	var doc map[string]any
	if err = json.Unmarshal(content, &doc); err != nil {
		return string(content)
	}
	switch value := doc[CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE].(type) {
	case nil:
		return ""
	case string:
		return value
	default:
		encoded, _ := json.Marshal(value) //nolint:errcheck // a decoded JSON value always encodes
		return string(encoded)
	}
}
