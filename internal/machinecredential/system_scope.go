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
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
)

// SystemLayer is the name of the configuration layer that holds the system scope credential.
const SystemLayer = "system"

// RegisterSystemCredential adds the system scope file under baseDir, read-only, as SystemLayer of
// CONFIG_KEY_MACHINE_IDENTITY_STORAGE in config. A profile derived from config reads its own system scope file. The
// layer stays empty while SystemScopeEnabled is false or baseDir is unusable.
func RegisterSystemCredential(config configuration.Configuration, baseDir string, logger *zerolog.Logger, opts ...SystemReaderOption) {
	reader := newSystemReader(logger, opts...)
	if err := configuration.AddLayer(config, SystemLayer, newSystemStorage(reader, baseDir, ""), CONFIG_KEY_MACHINE_IDENTITY_STORAGE); err != nil {
		reader.logger.Warn().Err(err).Msg("failed to register the system scope machine credential")
	}
	if err := config.AddKeyDependency(CONFIG_KEY_MACHINE_IDENTITY_STORAGE, configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED); err != nil {
		reader.logger.Warn().Err(err).Msg("failed to add a dependency for the system scope machine credential")
	}
}

var errSystemStorageReadOnly = errors.New("the system scope machine credential is read-only")

// The profile registry keeps a layer on derived profiles only through this method.
var _ interface {
	ForProfile(name string) (configuration.LayerStorage, error)
} = (*systemStorage)(nil)

// systemStorage is the read-only layer storage of one system scope file. It holds only
// CONFIG_KEY_MACHINE_IDENTITY_STORAGE.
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
	if !strings.EqualFold(key, CONFIG_KEY_MACHINE_IDENTITY_STORAGE) {
		return fmt.Errorf("the system scope storage does not hold %q", key)
	}
	return nil
}

// ForProfile returns the storage of the system scope file of the named profile.
func (s *systemStorage) ForProfile(name string) (configuration.LayerStorage, error) {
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
	doc, err := s.reader.read(s.path, s.baseDir)
	if err != nil {
		return nil, err
	}
	switch value := doc[key].(type) {
	case nil:
		return "", nil
	case string:
		return value, nil
	default:
		encoded, _ := json.Marshal(value) //nolint:errcheck // a decoded JSON value always encodes
		return string(encoded), nil
	}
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

// BoundOrigin returns the canonical origin of a credential from SystemLayer without parsing its key. It returns "" for
// a credential from any other source, for none, and for one whose origin cannot be read.
func BoundOrigin(config configuration.Configuration) string {
	value, system, err := readStored(config)
	if err != nil || !system {
		return ""
	}
	var stored storedCredential
	if json.Unmarshal([]byte(value), &stored) != nil {
		return ""
	}
	origin, err := CanonicalOrigin(stored.Origin)
	if err != nil {
		return ""
	}
	return origin
}

// readStored returns the stored credential and whether it came from SystemLayer, both from one read. On an error it
// reports whether SystemLayer failed.
func readStored(config configuration.Configuration) (string, bool, error) {
	value, layer, err := configuration.GetWithLayer(config, CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	if err != nil {
		return "", layer == SystemLayer, err
	}
	stored, ok := value.(string)
	if !ok {
		return "", false, nil
	}
	return stored, layer == SystemLayer, nil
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
