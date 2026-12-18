package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/snyk/error-catalog-golang-public/snyk"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"

	"github.com/snyk/go-application-framework/internal/api"
	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

//go:generate go tool github.com/golang/mock/mockgen -source=authenticator.go -destination ../mocks/authenticator.go -package mocks -self_package github.com/snyk/go-application-framework/pkg/auth/

type Authenticator interface {
	// Authenticate authenticates the user and returns an error if the authentication failed.
	// Returns ErrAuthTimedOut if the underlying request times out.
	Authenticate() error
	// AddAuthenticationHeader adds the authentication header to the request.
	AddAuthenticationHeader(request *http.Request) error
	// IsSupported returns true if the authenticator is ready for use.
	// If false is returned, it is not possible to add authentication headers/env vars.
	IsSupported() bool
}

type CancelableAuthenticator interface {
	Authenticator
	// CancelableAuthenticate authenticates the user and returns an error if the authentication failed.
	// Takes a context that can be used to interrupt the authentication.
	// Returns ErrAuthCanceled when interrupted due to a context cancellation.
	// Returns ErrAuthTimedOut if the underlying request times out.
	CancelableAuthenticate(ctx context.Context) error
}

var (
	// ErrAuthCanceled is returned when an auth request is canceled by the calling context.
	ErrAuthCanceled = errors.New("authentication failed (canceled)")
	// ErrAuthTimedOut is returned when an auth request times out.
	ErrAuthTimedOut = errors.New("authentication failed (timeout)")
	// ErrNoStoredClientCredential is returned by StoredClientCredential when no client credential is stored.
	ErrNoStoredClientCredential = machinecredential.ErrNotEnrolled
)

// StoredClientCredential returns the stored client credential: its client id and its private key as
// PKCS#8 PEM. The key is long-lived, so keep it off command lines, which other local users can read.
func StoredClientCredential(config configuration.Configuration) (clientID, privateKeyPEM string, err error) {
	credential, err := machinecredential.Load(config)
	if err != nil {
		return "", "", err
	}
	pemBytes, err := machineenrollment.EncodeKeyPEM(credential.Key)
	if err != nil {
		return "", "", err
	}
	return credential.ClientID, string(pemBytes), nil
}

// CreateAuthenticator returns the authenticator of the credential that CONFIG_KEY_ACTIVE_CREDENTIAL picks.
func CreateAuthenticator(config configuration.Configuration, httpClient *http.Client) Authenticator {
	switch CurrentCredential(config) {
	case CredentialKindMachine:
		if activeMachineKey(config) == machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE {
			return systemMachineAuthenticator(config, httpClient)
		}
		// a stored credential that cannot be read is an error rather than a reason to fall back
		identity, err := machinecredential.LoadIdentity(config)
		if err != nil {
			return &failingAuthenticator{err: &machinecredential.AuthenticationError{Err: fmt.Errorf("machine authentication failed, the stored machine credential cannot be used: %w", err)}}
		}
		return NewOAuth2AuthenticatorWithOpts(config, WithHttpClient(httpClient), WithClientIdentity(identity))
	case CredentialKindUser:
		if oauth := NewOAuth2AuthenticatorWithOpts(config, WithHttpClient(httpClient)); oauth.IsSupported() {
			return oauth
		}
	case CredentialKindNone:
	}
	// read again for every request, so a PAT or API token stored later is sent. A later OAuth login or
	// enrolment needs a new authenticator.
	return NewTokenAuthenticator(func() string {
		if CurrentCredential(config) != CredentialKindUser {
			return ""
		}
		return GetAuthHeader(config)
	})
}

// systemMachineAuthenticator authenticates with the system scope credential, bound to its origin. A broken credential
// fails every request rather than handing over to another source.
func systemMachineAuthenticator(config configuration.Configuration, httpClient *http.Client) Authenticator {
	identity, err := machinecredential.LoadSystemIdentity(config)
	if err != nil {
		return &failingAuthenticator{err: &machinecredential.AuthenticationError{Err: snyk.NewUnauthorisedError(
			"Machine authentication failed: "+err.Error(), snyk_errors.WithCause(err))}}
	}
	return NewOAuth2AuthenticatorWithOpts(config, WithHttpClient(httpClient), WithClientIdentity(identity), withBoundOrigin(identity.Origin))
}

// CurrentCredential reads CONFIG_KEY_ACTIVE_CREDENTIAL, or computes it when the key is unregistered or names
// no known kind.
// TODO: once clones stop sharing the key-dependency map and AddKeyDependency dedupes, consider
// registering the key here so unregistered configurations get caching.
func CurrentCredential(config configuration.Configuration) CredentialKind {
	switch kind := CredentialKind(config.GetString(CONFIG_KEY_ACTIVE_CREDENTIAL)); kind {
	case CredentialKindUser, CredentialKindMachine, CredentialKindNone:
		return kind
	}
	return activeCredential(config)
}

type failingAuthenticator struct {
	err error
}

func (f *failingAuthenticator) Authenticate() error { return f.err }

func (f *failingAuthenticator) AddAuthenticationHeader(*http.Request) error { return f.err }

func (f *failingAuthenticator) IsSupported() bool { return true }

func IsKnownOAuthEndpoint(endpoint string) bool {
	return api.IsFedramp(endpoint)
}
