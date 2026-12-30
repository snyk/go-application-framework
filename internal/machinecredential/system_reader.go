package machinecredential

import (
	"errors"
)

var errSystemScopeUnsupported = errors.New("the system scope is not supported on this platform")

var errSystemFileNotJSON = errors.New("the file is not a JSON object")

// systemTrust is what the trust check of the system scope file expects.
type systemTrust struct {
	ownerUID  uint32
	trustRoot string
}

// SystemReaderOption changes what the trust check of the system scope file expects.
type SystemReaderOption func(*systemTrust)

// WithTrustedOwner expects uid, instead of root, to own the file and its directories. It exists for tests, which
// cannot create files owned by root.
func WithTrustedOwner(uid uint32) SystemReaderOption {
	return func(r *systemTrust) { r.ownerUID = uid }
}

// WithTrustRoot stops the directory check at dir instead of "/". It exists for tests, whose temporary directory
// sits below directories they do not own.
func WithTrustRoot(dir string) SystemReaderOption {
	return func(r *systemTrust) { r.trustRoot = dir }
}

func newSystemTrust(opts ...SystemReaderOption) systemTrust {
	trust := systemTrust{trustRoot: "/"}
	for _, opt := range opts {
		opt(&trust)
	}
	return trust
}
