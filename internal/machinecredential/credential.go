// Package machinecredential stores the credential of an enrolled machine as one configuration value
// and signs client assertions with it. It must not import pkg/auth or pkg/workflow: pkg/auth depends
// on it.
package machinecredential

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/snyk/go-application-framework/internal/api"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

// CONFIG_KEY_MACHINE_IDENTITY_STORAGE holds the JSON encoded credential of the enrolled machine.
const CONFIG_KEY_MACHINE_IDENTITY_STORAGE = "INTERNAL_MACHINE_IDENTITY_STORAGE"

// CONFIG_KEY_DEVICE_TOKEN is the configuration key of the single-use device token that machine.enroll
// takes as its --device-token flag. It lives here so that log scrubbing can redact it without
// importing the workflow.
const CONFIG_KEY_DEVICE_TOKEN = "device-token"

// CONFIG_KEY_FLEET_KEY is the configuration key of the base64 encoded fleet key that machine.enroll
// takes as its --fleet-key flag. Like CONFIG_KEY_DEVICE_TOKEN it lives here for log scrubbing.
const CONFIG_KEY_FLEET_KEY = "fleet-key"

// minSecretTermLength is the shortest value redacted from logs; anything shorter would also redact
// unrelated text.
const minSecretTermLength = 16

// ErrNotEnrolled is returned by Load when no credential is stored.
var ErrNotEnrolled = errors.New("this machine is not enrolled")

var (
	errNoStorage = errors.New("the configuration has no storage to persist the machine credential in")
	errNoOrigin  = errors.New("machine credential has no origin")
)

// AuthenticationError means an enrolled machine cannot authenticate as itself, so no authenticated request may be sent.
type AuthenticationError struct {
	Err error
}

func (e *AuthenticationError) Error() string { return e.Err.Error() }

func (e *AuthenticationError) Unwrap() error { return e.Err }

// Credential is what an enrolled machine authenticates with.
type Credential struct {
	ClientID string
	Key      crypto.Signer
	// Origin is the API origin the credential is bound to, or "" when it is not bound.
	Origin string
	// FleetKeyID is the RFC 7638 thumbprint of the fleet key that enrolled the machine, or "" when it enrolled otherwise.
	FleetKeyID string
}

type storedCredential struct {
	ClientID      string `json:"client_id"`
	PrivateKeyPEM string `json:"private_key_pem"`
	Origin        string `json:"origin,omitempty"`
	FleetKeyID    string `json:"fleet_key_id,omitempty"`
}

// Save persists credential as a single configuration value, then updates the in-memory view. A system scope
// credential is bound to its origin, so a system write of a credential without one is refused.
func Save(ctx context.Context, config configuration.Configuration, credential Credential) error {
	value, err := encode(credential)
	if err != nil {
		return err
	}
	if _, err = decode(value, IsSystemWrite(config)); err != nil {
		return fmt.Errorf("failed storing machine credential: %w", err)
	}
	// marked on config itself: Clone does not copy the mark, and every workflow runs on a clone
	config.PersistInStorage(CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	err = config.SetWithError(ctx, CONFIG_KEY_MACHINE_IDENTITY_STORAGE, value)
	switch {
	case errors.Is(err, configuration.ErrNoStorage):
		return errNoStorage
	case err != nil:
		return fmt.Errorf("failed storing machine credential: %w", err)
	}
	return nil
}

// Publish makes an already saved credential visible in config's in-memory view without writing
// the storage. Hosts use it for configurations other than the one Save was given, such as the
// engine's own, which workflows do not run on.
func Publish(config configuration.Configuration, credential Credential) error {
	value, err := encode(credential)
	if err != nil {
		return err
	}
	config.Set(CONFIG_KEY_MACHINE_IDENTITY_STORAGE, value)
	return nil
}

func encode(credential Credential) (string, error) {
	keyPEM, err := machineenrollment.EncodeKeyPEM(credential.Key)
	if err != nil {
		return "", err
	}
	origin := credential.Origin
	if origin != "" {
		origin, err = api.GetCanonicalApiOrigin(origin)
		if err != nil {
			return "", fmt.Errorf("failed encoding machine credential origin: %w", err)
		}
	}
	value, err := json.Marshal(storedCredential{
		ClientID:      credential.ClientID,
		PrivateKeyPEM: string(keyPEM),
		Origin:        origin,
		FleetKeyID:    credential.FleetKeyID,
	})
	if err != nil {
		return "", fmt.Errorf("failed encoding machine credential: %w", err)
	}
	return string(value), nil
}

// Load reads the stored credential, or returns ErrNotEnrolled when none is stored. An unreadable or invalid system
// scope file returns an error that names the file without repeating its content.
func Load(config configuration.Configuration) (Credential, error) {
	raw, err := config.GetWithError(CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	if err != nil {
		return Credential{}, err
	}
	if raw == nil || configuration.IsKeyDeleted(raw) {
		return Credential{}, ErrNotEnrolled
	}
	value, isString := raw.(string)
	if !isString {
		return Credential{}, fmt.Errorf("value for key %s is not a string", CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	}
	return decode(value, false)
}

func decode(value string, requireOrigin bool) (Credential, error) {
	if value == "" {
		return Credential{}, ErrNotEnrolled
	}

	var stored storedCredential
	if err := json.Unmarshal([]byte(value), &stored); err != nil {
		return Credential{}, fmt.Errorf("failed decoding machine credential: %w", err)
	}
	if stored.ClientID == "" {
		return Credential{}, errors.New("machine credential has no client id")
	}
	if requireOrigin && stored.Origin == "" {
		return Credential{}, errNoOrigin
	}
	key, err := machineenrollment.ParseKeyPEM([]byte(stored.PrivateKeyPEM))
	if err != nil {
		return Credential{}, err
	}
	origin := stored.Origin
	if origin != "" {
		origin, err = api.GetCanonicalApiOrigin(origin)
		if err != nil {
			return Credential{}, fmt.Errorf("machine credential has invalid origin: %w", err)
		}
	}
	return Credential{ClientID: stored.ClientID, Key: key, Origin: origin, FleetKeyID: stored.FleetKeyID}, nil
}

// StoredClientID returns the client id of a stored credential value without parsing its key, or "" when value
// does not decode.
func StoredClientID(value string) string {
	var stored storedCredential
	if json.Unmarshal([]byte(value), &stored) != nil {
		return ""
	}
	return stored.ClientID
}

// Identity is a loaded credential that signs client assertions without exposing its key.
type Identity struct {
	ClientID string
	// Origin is the API origin the credential is bound to, or "" when it is not bound.
	Origin string
	Signer Signer
}

// LoadIdentity reads the stored credential as an Identity, or returns ErrNotEnrolled when there is none. An unreadable
// or invalid system scope file returns an error that names the file without repeating its content.
func LoadIdentity(config configuration.Configuration) (Identity, error) {
	credential, err := Load(config)
	if err != nil {
		return Identity{}, err
	}
	return credential.Identity(), nil
}

// Identity returns credential as an Identity, for a credential that is not stored yet.
func (c Credential) Identity() Identity {
	return Identity{ClientID: c.ClientID, Origin: c.Origin, Signer: NewKeySigner(c.Key)}
}

// SecretTerms returns the values of the stored credentials that must not appear in logs: the PEM of
// the key and each of its lines. The client id is deliberately left out. It reads the stored values
// without validating them, so it also covers a credential Load rejects, and a value that is not JSON, whatever its
// source.
func SecretTerms(config configuration.Configuration) []string {
	//nolint:errcheck // a value that cannot be used is still returned, and must be redacted
	raw, _ := config.GetWithError(CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	value, isString := raw.(string)
	if !isString {
		return nil
	}
	terms := keyLineTerms(value)
	var stored storedCredential
	if err := json.Unmarshal([]byte(value), &stored); err != nil {
		return terms
	}
	if pem := strings.TrimSpace(stored.PrivateKeyPEM); len(pem) >= minSecretTermLength {
		terms = append(terms, pem)
	}
	for _, line := range strings.Split(stored.PrivateKeyPEM, "\n") {
		if line = strings.TrimSpace(line); len(line) >= minSecretTermLength && !strings.HasPrefix(line, "-----") {
			terms = append(terms, line)
		}
	}
	return terms
}

// CheckStorage returns the error of configuration.CheckStorage, which also loads the stored credential into
// config so that its in-memory value matches the file.
func CheckStorage(ctx context.Context, config configuration.Configuration) error {
	return configuration.CheckStorage(ctx, config, CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
}

// BoundOrigin returns the canonical origin of the stored credential, whatever its scope, without parsing its key. It
// returns "" for none, for one without an origin, and for one whose origin cannot be read. A credential that cannot be
// used still binds to its origin.
func BoundOrigin(config configuration.Configuration) string {
	//nolint:errcheck // a value that cannot be used is still returned with its error
	raw, _ := config.GetWithError(CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	value, isString := raw.(string)
	if !isString || value == "" {
		return ""
	}
	var stored storedCredential
	if json.Unmarshal([]byte(value), &stored) != nil {
		return ""
	}
	origin, err := api.GetCanonicalApiOrigin(stored.Origin)
	if err != nil {
		return ""
	}
	return origin
}

var base64Run = regexp.MustCompile(`[A-Za-z0-9+/=]{16,}`)

// keyLineTerms returns the key lines of a stored value without decoding it as JSON, so that a half-written value is
// redacted too.
func keyLineTerms(value string) []string {
	if !strings.Contains(value, "PRIVATE KEY") {
		return nil
	}
	var terms []string
	for _, line := range strings.Split(strings.ReplaceAll(value, `\n`, "\n"), "\n") {
		terms = append(terms, base64Run.FindAllString(line, -1)...)
	}
	return terms
}

// FleetKeyID returns the fleet key id of the stored credential, or "" when there is none. It reads only that field, so a
// credential whose key cannot be parsed still reports it.
func FleetKeyID(config configuration.Configuration) (string, error) {
	value, err := config.GetStringWithError(CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	if err != nil {
		return "", err
	}
	var stored storedCredential
	if json.Unmarshal([]byte(value), &stored) != nil {
		return "", nil //nolint:nilerr // a malformed value holds no fleet key id
	}
	return stored.FleetKeyID, nil
}
