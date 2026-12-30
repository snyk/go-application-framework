package machinecredential

import (
	"context"
	"crypto"
	"time"

	"github.com/snyk/go-application-framework/internal/machineenrollment"
)

// Signer signs client assertions for a client. It has the method set of auth.ClientAssertionProvider,
// which this package cannot import.
type Signer interface {
	ClientAssertion(ctx context.Context, clientID, tokenURL string) (assertionType, assertion string, err error)
}

// KeySigner signs client assertions with a key held in memory.
type KeySigner struct {
	key crypto.Signer
}

// NewKeySigner returns a KeySigner for key.
func NewKeySigner(key crypto.Signer) *KeySigner {
	return &KeySigner{key: key}
}

// ClientAssertion returns the client assertion type and a client assertion for clientID, addressed
// to tokenURL.
func (s *KeySigner) ClientAssertion(_ context.Context, clientID, tokenURL string) (string, string, error) {
	assertion, err := machineenrollment.ClientAssertion(s.key, clientID, tokenURL, time.Now())
	if err != nil {
		return "", "", err
	}
	return machineenrollment.ClientAssertionType, assertion, nil
}
