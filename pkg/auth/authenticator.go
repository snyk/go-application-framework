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
	// ErrNoStoredClientCredential is returned by StoredClientCredential when no scope holds a client credential. An
	// unreadable or invalid system scope file returns a different error.
	ErrNoStoredClientCredential = machinecredential.ErrNotEnrolled
)

// StoredClientCredential returns the stored client credential: its client id and its private key as
// PKCS#8 PEM. The key is long-lived, so keep it off command lines, which other local users can read. It returns
// ErrNoStoredClientCredential only when no scope holds a credential. A system scope file that cannot be read or
// decoded, or a system scope credential without an origin, returns an error that names the file without its content.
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
		// a stored credential that cannot be read is an error rather than a reason to fall back
		identity, err := machinecredential.LoadIdentity(config)
		switch {
		case err != nil && systemScopeActive(config):
			return &failingAuthenticator{err: &machinecredential.AuthenticationError{Err: snyk.NewUnauthorisedError(
				"Machine authentication failed: "+err.Error(), snyk_errors.WithCause(err))}}
		case err != nil:
			return &failingAuthenticator{err: &machinecredential.AuthenticationError{Err: fmt.Errorf("machine authentication failed, the stored machine credential cannot be used: %w", err)}}
		case identity.System:
			return NewOAuth2AuthenticatorWithOpts(config, WithHttpClient(httpClient), WithClientIdentity(identity), withBoundOrigin(identity.Origin))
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

// CurrentCredential returns the kind of credential requests are authenticated with. It reads
// CONFIG_KEY_ACTIVE_CREDENTIAL, whose default function a login replaces to force the user token. CreateAppEngine
// registers the key; a configuration built without it has no default function for the key, so the kind is computed
// here.
func CurrentCredential(config configuration.Configuration) CredentialKind {
	switch kind := CredentialKind(config.GetString(CONFIG_KEY_ACTIVE_CREDENTIAL)); kind {
	case CredentialKindUser, CredentialKindMachine, CredentialKindNone:
		return kind
	}
	kind, _ := activeCredential(config)
	return kind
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

// systemScopeActive reports whether the machine credential comes from the system scope, from one read.
func systemScopeActive(config configuration.Configuration) bool {
	_, scope := activeCredential(config)
	return scope == credentialScopeSystem
}
