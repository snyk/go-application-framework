package machinecredential

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"

	"github.com/snyk/go-application-framework/internal/configprofile"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
)

// RegisterSystemCredential makes the system scope file under baseDir, read-only, the only source of
// CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE in config and in each profile derived from it. The key stays empty while
// SystemScopeEnabled is false or baseDir is unusable.
func RegisterSystemCredential(config configuration.Configuration, baseDir string, logger *zerolog.Logger, opts ...SystemReaderOption) {
	reader := newSystemReader(logger, opts...)
	if err := configuration.SetScopedStorage(config, newSystemStorage(reader, baseDir, ""), CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE); err != nil {
		reader.logger.Warn().Err(err).Msg("failed to register the system scope machine credential")
	}
	if err := config.AddKeyDependency(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED); err != nil {
		reader.logger.Warn().Err(err).Msg("failed to add a dependency for the system scope machine credential")
	}
}

var errSystemStorageReadOnly = errors.New("the system scope machine credential is read-only")

// The profile registry registers a scoped storage on derived profiles only through this method.
var _ interface {
	ForProfile(name string) (configuration.ScopedStorage, error)
} = (*systemStorage)(nil)

// systemStorage is the read-only scoped storage of one system scope file. It holds only
// CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE.
type systemStorage struct {
	reader        *systemReader
	baseDir       string
	path          string
	pathErr       error
	reportPathErr func()
}

func newSystemStorage(reader *systemReader, baseDir, profileName string) *systemStorage {
	path, err := SystemFilePath(baseDir, profileName)
	return &systemStorage{
		reader:  reader,
		baseDir: baseDir,
		path:    path,
		pathErr: err,
		reportPathErr: sync.OnceFunc(func() {
			reader.logger.Warn().Err(err).Msg("ignoring the system scope machine credential")
		}),
	}
}

func checkSystemKey(key string) error {
	if !strings.EqualFold(key, CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE) {
		return fmt.Errorf("the system scope storage does not hold %q", key)
	}
	return nil
}

// ForProfile returns the storage of the system scope file of the named profile.
func (s *systemStorage) ForProfile(name string) (configuration.ScopedStorage, error) {
	if err := configprofile.ValidateName(name); err != nil {
		return nil, err
	}
	return newSystemStorage(s.reader, s.baseDir, name), nil
}

func (s *systemStorage) Get(config configuration.Configuration, key string) (any, error) {
	if err := checkSystemKey(key); err != nil {
		return nil, err
	}
	if !SystemScopeEnabled(config) {
		return "", nil
	}
	if s.pathErr != nil {
		s.reportPathErr()
		return "", nil //nolint:nilerr // an unusable base directory leaves the key empty, as a missing file does
	}
	return s.reader.read(s.path, s.baseDir), nil
}

func (s *systemStorage) Set(key string, _ any) error {
	if err := checkSystemKey(key); err != nil {
		return err
	}
	return errSystemStorageReadOnly
}

func (s *systemStorage) Refresh(configuration.Configuration, string) error {
	return nil
}

func (s *systemStorage) Lock(context.Context, time.Duration) error {
	return errSystemStorageReadOnly
}

func (s *systemStorage) Unlock() error {
	return errSystemStorageReadOnly
}

// HasSystemCredential reports whether config holds a system scope credential, usable or not.
func HasSystemCredential(config configuration.Configuration) bool {
	return config.GetString(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE) != ""
}

// SystemOrigin returns the canonical origin of the system scope credential, or "" when there is none or it cannot be
// read. It does not parse the key.
func SystemOrigin(config configuration.Configuration) string {
	var stored storedCredential
	if json.Unmarshal([]byte(config.GetString(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE)), &stored) != nil {
		return ""
	}
	origin, err := CanonicalOrigin(stored.Origin)
	if err != nil {
		return ""
	}
	return origin
}

// LoadSystemIdentity reads the system scope credential, or returns ErrNotEnrolled when there is none. Unlike a user
// scope credential it must name its origin. An error names the file and never repeats its content.
func LoadSystemIdentity(config configuration.Configuration) (Identity, error) {
	value := config.GetString(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE)
	if value == "" {
		return Identity{}, ErrNotEnrolled
	}
	identity, err := decodeSystemIdentity(value)
	if err != nil {
		return Identity{}, fmt.Errorf("the system scope machine credential in %s cannot be used: %w", systemFileOf(config), err)
	}
	return identity, nil
}

func decodeSystemIdentity(value string) (Identity, error) {
	var stored storedCredential
	if json.Unmarshal([]byte(value), &stored) != nil {
		return Identity{}, errors.New("it is not valid JSON")
	}
	switch {
	case stored.ClientID == "":
		return Identity{}, errors.New("it has no client id")
	case stored.PrivateKeyPEM == "":
		return Identity{}, errors.New("it has no private key")
	case stored.Origin == "":
		return Identity{}, errors.New("it has no origin")
	}
	origin, err := CanonicalOrigin(stored.Origin)
	if err != nil {
		return Identity{}, fmt.Errorf("its origin is invalid: %w", err)
	}
	key, err := machineenrollment.ParseKeyPEM([]byte(stored.PrivateKeyPEM))
	if err != nil {
		return Identity{}, err
	}
	return Credential{ClientID: stored.ClientID, Key: key, Origin: origin}.Identity(), nil
}

func systemFileOf(config configuration.Configuration) string {
	baseDir, err := SystemBaseDir()
	if err != nil {
		return "the system scope file"
	}
	path, err := SystemFilePath(baseDir, profile.Name(config))
	if err != nil {
		return "the system scope file"
	}
	return path
}

// BoundOrigin returns the origin that requests must go to while the system scope machine credential is active, or ""
// while requests are not bound to an endpoint. machineActive tells whether a machine credential is the active one.
func BoundOrigin(config configuration.Configuration, machineActive bool) string {
	if !machineActive || config.GetString(CONFIG_KEY_MACHINE_IDENTITY_STORAGE) != "" {
		return ""
	}
	return SystemOrigin(config)
}

var base64Run = regexp.MustCompile(`[A-Za-z0-9+/=]{16,}`)

// systemSecretTerms returns the key lines of the system scope value without decoding it as JSON, so that a
// half-written file is redacted too.
func systemSecretTerms(value string) []string {
	if !strings.Contains(value, "PRIVATE KEY") {
		return nil
	}
	var terms []string
	for _, line := range strings.Split(strings.ReplaceAll(value, `\n`, "\n"), "\n") {
		terms = append(terms, base64Run.FindAllString(line, -1)...)
	}
	return terms
}
