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
	"io/fs"
	"strings"
	"time"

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

const storageLockRetryDelay = 100 * time.Millisecond

// ErrNotEnrolled is returned by Load when no credential is stored.
var ErrNotEnrolled = errors.New("this machine is not enrolled")

var errNoStorage = errors.New("the configuration has no storage to persist the machine credential in")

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
}

// StoredFields are the JSON fields of a stored credential. The daemon's key file embeds them, so the two
// formats share one definition of the names and of the key encoding.
type StoredFields struct {
	ClientID      string `json:"client_id"`
	PrivateKeyPEM string `json:"private_key_pem"`
}

// ParseKey parses PrivateKeyPEM. It does not check ClientID.
func (f StoredFields) ParseKey() (crypto.Signer, error) {
	return machineenrollment.ParseKeyPEM([]byte(f.PrivateKeyPEM))
}

// Save persists credential as a single configuration value. It writes through the storage
// directly, because Configuration.Set drops storage errors, and only then updates the in-memory view.
func Save(ctx context.Context, config configuration.Configuration, credential Credential) error {
	value, err := encode(credential)
	if err != nil {
		return err
	}

	storage := config.GetStorage()
	if storage == nil {
		return errNoStorage
	}
	// The lock only excludes other lock holders (token refresh, Save); other persisted writes take
	// an in-process mutex only.
	if err = storage.Lock(ctx, storageLockRetryDelay); err != nil {
		return fmt.Errorf("failed locking the configuration storage: %w", err)
	}
	defer func() { _ = storage.Unlock() }() //nolint:errcheck // nothing to do about a failed unlock

	if err = storage.Set(CONFIG_KEY_MACHINE_IDENTITY_STORAGE, value); err != nil {
		return fmt.Errorf("failed storing machine credential: %w", err)
	}
	// The key is deliberately not marked persisted: Set would then write the storage again, unlocked.
	config.Set(CONFIG_KEY_MACHINE_IDENTITY_STORAGE, value)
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
	value, err := json.Marshal(StoredFields{ClientID: credential.ClientID, PrivateKeyPEM: string(keyPEM)})
	if err != nil {
		return "", fmt.Errorf("failed encoding machine credential: %w", err)
	}
	return string(value), nil
}

// Load reads the stored credential, or returns ErrNotEnrolled when there is none.
func Load(config configuration.Configuration) (Credential, error) {
	value := config.GetString(CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	if value == "" {
		return Credential{}, ErrNotEnrolled
	}

	var stored StoredFields
	if err := json.Unmarshal([]byte(value), &stored); err != nil {
		return Credential{}, fmt.Errorf("failed decoding machine credential: %w", err)
	}
	if stored.ClientID == "" {
		return Credential{}, errors.New("machine credential has no client id")
	}
	key, err := stored.ParseKey()
	if err != nil {
		return Credential{}, err
	}
	return Credential{ClientID: stored.ClientID, Key: key}, nil
}

// Identity is a loaded credential that signs client assertions without exposing its key.
type Identity struct {
	ClientID string
	// Origin is the API origin the credential is bound to, or "" when it is not bound.
	Origin string
	Signer *Signer
}

// LoadIdentity reads the stored credential as an Identity, or returns ErrNotEnrolled when there is none.
func LoadIdentity(config configuration.Configuration) (Identity, error) {
	credential, err := Load(config)
	if err != nil {
		return Identity{}, err
	}
	return credential.Identity(), nil
}

// Identity returns credential as an Identity, for a credential that is not stored yet.
func (c Credential) Identity() Identity {
	return Identity{ClientID: c.ClientID, Signer: NewSigner(c.Key)}
}

// SecretTerms returns the values of the stored credential that must not appear in logs: the PEM of
// the key and each of its lines. The client id is deliberately left out. It reads the stored value
// without validating it, so it also covers a credential Load rejects.
func SecretTerms(config configuration.Configuration) []string {
	var stored StoredFields
	if err := json.Unmarshal([]byte(config.GetString(CONFIG_KEY_MACHINE_IDENTITY_STORAGE)), &stored); err != nil {
		return nil
	}
	var terms []string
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

// CheckStorage returns the error of configuration.CheckStorage, then loads the stored credential into
// config so that its in-memory value matches the file. A missing file is usable and holds no credential.
func CheckStorage(ctx context.Context, config configuration.Configuration) error {
	// Before taking the lock: configuration.CheckStorage locks the storage too, and Lock is not re-entrant.
	if err := configuration.CheckStorage(ctx, config); err != nil {
		return err
	}
	storage := config.GetStorage()
	if err := storage.Lock(ctx, storageLockRetryDelay); err != nil {
		switch {
		case errors.Is(err, context.Canceled):
			return fmt.Errorf("the configuration storage cannot be locked: %w", err)
		case errors.Is(err, context.DeadlineExceeded):
			return fmt.Errorf("the configuration storage is busy: %v", err) //nolint:errorlint // a host maps a wrapped context.DeadlineExceeded to its own exit code
		default:
			return fmt.Errorf("the configuration storage cannot be locked or written: %w", err)
		}
	}
	defer func() { _ = storage.Unlock() }() //nolint:errcheck // nothing to do about a failed unlock

	// Refreshing into a scratch configuration tells a stored credential apart from one only held in memory.
	stored := configuration.NewWithOpts()
	if err := storage.Refresh(stored, CONFIG_KEY_MACHINE_IDENTITY_STORAGE); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("failed reading the configuration storage: %w", err)
	}
	if stored.IsSet(CONFIG_KEY_MACHINE_IDENTITY_STORAGE) {
		config.Set(CONFIG_KEY_MACHINE_IDENTITY_STORAGE, stored.Get(CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
	}
	return nil
}

// Clear removes the stored credential. Like Save it writes through the storage under its lock, so a
// failure is returned; the in-memory view is only cleared once the stored value is gone.
func Clear(ctx context.Context, config configuration.Configuration) error {
	if storage := config.GetStorage(); storage != nil {
		if err := storage.Lock(ctx, storageLockRetryDelay); err != nil {
			return fmt.Errorf("failed locking the configuration storage: %w", err)
		}
		defer func() { _ = storage.Unlock() }() //nolint:errcheck // nothing to do about a failed unlock

		// An empty struct is the deletion marker JsonStorage.Set understands (see Configuration.Unset).
		if err := storage.Set(CONFIG_KEY_MACHINE_IDENTITY_STORAGE, struct{}{}); err != nil {
			return fmt.Errorf("failed removing the machine credential: %w", err)
		}
	}
	config.Set(CONFIG_KEY_MACHINE_IDENTITY_STORAGE, "")
	return nil
}
