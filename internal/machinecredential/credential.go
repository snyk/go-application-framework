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
	"net"
	"net/url"
	"regexp"
	"strconv"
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
	// Origin is the API origin the credential is bound to, or "" when it is not bound.
	Origin string
	// FleetKeyID is the RFC 7638 thumbprint of the fleet key the machine enrolled with, or "" when it enrolled otherwise.
	FleetKeyID string
}

type storedCredential struct {
	ClientID      string `json:"client_id"`
	PrivateKeyPEM string `json:"private_key_pem"`
	Origin        string `json:"origin,omitempty"`
	FleetKeyID    string `json:"fleet_key_id,omitempty"`
}

// Save persists credential as a single configuration value, then updates the in-memory view.
func Save(ctx context.Context, config configuration.Configuration, credential Credential) error {
	value, err := encode(credential)
	if err != nil {
		return err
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
		origin, err = CanonicalOrigin(origin)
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

// Load reads the stored credential, or returns ErrNotEnrolled when no scope holds one. A credential from SystemLayer
// must name its origin. An unreadable or invalid system scope file returns an error that names the file without
// repeating its content.
func Load(config configuration.Configuration) (Credential, error) {
	credential, _, err := load(config)
	return credential, err
}

// load reads and decodes the stored credential and reports whether it came from SystemLayer, both from one read.
func load(config configuration.Configuration) (Credential, bool, error) {
	value, layer, err := configuration.GetStringWithLayer(config, CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	system := layer == SystemLayer
	var credential Credential
	if err == nil {
		credential, err = decode(value, system)
	}
	if system && err != nil && !errors.Is(err, ErrNotEnrolled) {
		err = fmt.Errorf("the system scope machine credential in %s cannot be used: %w", systemFileOf(config), err)
	}
	return credential, system, err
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
		return Credential{}, errors.New("machine credential has no origin")
	}
	key, err := machineenrollment.ParseKeyPEM([]byte(stored.PrivateKeyPEM))
	if err != nil {
		return Credential{}, err
	}
	origin := stored.Origin
	if origin != "" {
		origin, err = CanonicalOrigin(origin)
		if err != nil {
			return Credential{}, fmt.Errorf("machine credential has invalid origin: %w", err)
		}
	}
	return Credential{ClientID: stored.ClientID, Key: key, Origin: origin, FleetKeyID: stored.FleetKeyID}, nil
}

// Identity is a loaded credential that signs client assertions without exposing its key.
type Identity struct {
	ClientID string
	// Origin is the API origin the credential is bound to, or "" when it is not bound.
	Origin string
	Signer Signer
	// System is true for a credential from SystemLayer, the system scope.
	System bool
}

// LoadIdentity reads the stored credential as an Identity, or returns ErrNotEnrolled when there is none. A credential
// from SystemLayer must name its origin, and its error names the file without repeating its content.
func LoadIdentity(config configuration.Configuration) (Identity, error) {
	credential, system, err := load(config)
	if err != nil {
		return Identity{}, err
	}
	identity := credential.Identity()
	identity.System = system
	return identity, nil
}

// Identity returns credential as an Identity, for a credential that is not stored yet.
func (c Credential) Identity() Identity {
	return Identity{ClientID: c.ClientID, Origin: c.Origin, Signer: NewKeySigner(c.Key)}
}

// SecretTerms returns the values of the stored credentials that must not appear in logs: the PEM of
// the key and each of its lines. The client id is deliberately left out. It reads the stored values
// without validating them, so it also covers a credential Load rejects, and the system scope value
// even when it is not JSON.
func SecretTerms(config configuration.Configuration) []string {
	value, layer, err := configuration.GetStringWithLayer(config, CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	if err != nil {
		return nil
	}
	var terms []string
	if layer == SystemLayer {
		terms = systemSecretTerms(value)
	}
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

// CanonicalOrigin normalizes rawURL into the canonical http(s) API origin stored in
// Credential.Origin and used when matching a credential against an API endpoint.
func CanonicalOrigin(rawURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", errors.New("API URL must be a valid http(s) URL")
	}
	origin, err := exactOrigin(u)
	if err != nil {
		return "", err
	}
	return api.GetCanonicalApiUrl(*origin)
}

// exactOrigin returns the scheme, lowercased host and non-default port of u, without the API host rewrite.
func exactOrigin(u *url.URL) (*url.URL, error) {
	invalid := errors.New("API URL must be a valid http(s) URL")
	if u.Hostname() == "" || u.User != nil {
		return nil, invalid
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, invalid
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port != "" {
		portNum, parseErr := strconv.ParseUint(port, 10, 16)
		if parseErr != nil || portNum == 0 {
			return nil, invalid
		}
		if (scheme == "https" && portNum == 443) || (scheme == "http" && portNum == 80) {
			port = ""
		} else {
			port = strconv.FormatUint(portNum, 10)
		}
	}
	switch {
	case port != "":
		host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		host = "[" + host + "]"
	}
	return &url.URL{Scheme: scheme, Host: host}, nil
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// IsOriginHost reports whether requestURL goes to origin, or to the subdomain of origin named in subdomains, by
// exact scheme, host and port. An entry of subdomains that is not a single lowercase DNS label is ignored.
func IsOriginHost(origin string, requestURL *url.URL, subdomains []string) bool {
	if requestURL == nil {
		return false
	}
	target, err := exactOrigin(requestURL)
	if err != nil {
		return false
	}
	if target.String() == origin {
		return true
	}
	for _, subdomain := range subdomains {
		if !dnsLabel.MatchString(subdomain) {
			continue
		}
		if derived, err := api.DeriveSubdomainUrl(origin, subdomain); err == nil && derived == target.String() {
			return true
		}
	}
	return false
}

// Clear removes the stored credential. A failure is returned, and the in-memory view is only cleared once
// the stored value is gone. Without storage only the in-memory view is cleared.
func Clear(ctx context.Context, config configuration.Configuration) error {
	err := config.UnsetWithError(ctx, CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	switch {
	case errors.Is(err, configuration.ErrNoStorage):
		config.Set(CONFIG_KEY_MACHINE_IDENTITY_STORAGE, "")
	case err != nil:
		return fmt.Errorf("failed removing the machine credential: %w", err)
	}
	return nil
}

// FleetKeyID returns the fleet key id of the stored credential, or "" when there is none. It reads only that field, so a
// credential whose key cannot be parsed still reports it. It returns the error of a stored value that cannot be read.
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
