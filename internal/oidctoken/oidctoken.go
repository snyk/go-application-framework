// Package oidctoken obtains the OIDC ID token a CI provider issues to its running job, for
// enrolling the machine that runs it. Providers are listed in providers; adding one means
// implementing Provider and adding it there.
package oidctoken

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// RequestTimeout bounds a single request for a token to a provider.
	RequestTimeout = 15 * time.Second

	maxResponseBodySize = 64 << 10

	githubRequestURLEnv   = "ACTIONS_ID_TOKEN_REQUEST_URL"
	githubRequestTokenEnv = "ACTIONS_ID_TOKEN_REQUEST_TOKEN" //nolint:gosec // an environment variable's name, not a credential
)

// EnvironmentVariables are the environment variables whose values are secrets of a provider's token request.
var EnvironmentVariables = []string{githubRequestTokenEnv}

// LookupEnv reads an environment variable, like os.LookupEnv.
type LookupEnv func(key string) (string, bool)

// ErrNoProvider is returned when the environment is not one a provider can issue a token in.
var ErrNoProvider = errors.New("no OIDC token was given and none can be requested in this environment: pass one with --token, " +
	"or run in GitHub Actions in a job with the permission `id-token: write` (it sets " + githubRequestURLEnv + " and " + githubRequestTokenEnv + ")")

// Provider issues OIDC ID tokens for the job it runs in.
type Provider interface {
	// Name identifies the provider in errors.
	Name() string
	// Detect reports whether the environment is the provider's.
	Detect(env LookupEnv) bool
	// Fetch requests a token for audience. httpClient must not add authentication.
	Fetch(ctx context.Context, httpClient *http.Client, env LookupEnv, audience string) (string, error)
}

var providers = []Provider{githubActions{}}

// Fetch requests a token for audience from the provider whose environment this is, or returns
// ErrNoProvider. Errors never contain the token or the provider's response body.
func Fetch(ctx context.Context, httpClient *http.Client, env LookupEnv, audience string) (string, error) {
	if httpClient == nil {
		return "", errors.New("requesting an OIDC token needs an http client")
	}
	for _, p := range providers {
		if !p.Detect(env) {
			continue
		}
		reqCtx, cancel := context.WithTimeout(ctx, RequestTimeout)
		defer cancel()
		token, err := p.Fetch(reqCtx, httpClient, env, audience)
		if err != nil {
			return "", fmt.Errorf("failed requesting an OIDC token from %s: %w", p.Name(), err)
		}
		return token, nil
	}
	return "", ErrNoProvider
}

type githubActions struct{}

func (githubActions) Name() string { return "GitHub Actions" }

func (githubActions) Detect(env LookupEnv) bool {
	return value(env, githubRequestURLEnv) != "" && value(env, githubRequestTokenEnv) != ""
}

func (githubActions) Fetch(ctx context.Context, httpClient *http.Client, env LookupEnv, audience string) (string, error) {
	requestURL, err := withAudience(value(env, githubRequestURLEnv), audience)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return "", errors.New("the request URL is invalid")
	}
	req.Header.Set("Authorization", "Bearer "+value(env, githubRequestTokenEnv))
	req.Header.Set("Accept", "application/json; api-version=2.0")

	res, err := httpClient.Do(req)
	if err != nil {
		// The URL carries no secret, but a transport error may repeat it needlessly.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return "", err
	}
	defer func() { _ = res.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBodySize))
	if err != nil {
		return "", fmt.Errorf("failed reading the response: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the request returned %d (does the job have the permission `id-token: write`?)", res.StatusCode)
	}
	var parsed struct {
		Value string `json:"value"`
	}
	if err = json.Unmarshal(body, &parsed); err != nil || parsed.Value == "" {
		return "", errors.New("the response has no token")
	}
	return parsed.Value, nil
}

// withAudience appends the audience parameter to a URL that may have a query already.
func withAudience(rawURL, audience string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", errors.New("the request URL is invalid")
	}
	query := u.RawQuery
	if query != "" {
		query += "&"
	}
	u.RawQuery = query + "audience=" + url.QueryEscape(audience)
	return u.String(), nil
}

func value(env LookupEnv, key string) string {
	v, _ := env(key)
	return strings.TrimSpace(v)
}
