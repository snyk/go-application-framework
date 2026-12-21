package auth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"

	"github.com/snyk/error-catalog-golang-public/snyk"
	"golang.org/x/oauth2"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

// withBoundOrigin sends tokens requests to origin and refuses to authenticate while the configured API URL is another.
func withBoundOrigin(origin string) OAuth2AuthenticatorOption {
	return func(o *oAuth2Authenticator) { o.boundOrigin = origin }
}

// checkEndpointBinding fails when the configured API URL is not the bound origin, before anything is sent.
func (o *oAuth2Authenticator) checkEndpointBinding() error {
	if o.boundOrigin == "" {
		return nil
	}
	apiURL := o.config.GetString(configuration.API_URL)
	if canonical, err := machinecredential.CanonicalOrigin(apiURL); err == nil && canonical == o.boundOrigin {
		return nil
	}
	return &machinecredential.AuthenticationError{Err: snyk.NewUnauthorisedError(fmt.Sprintf(
		"This machine is enrolled for %s, but the configured API URL is %s. The machine credential is only sent to %s. "+
			"Remove the API URL setting, or point it at %s.", o.boundOrigin, apiURL, o.boundOrigin, o.boundOrigin))}
}

// checkRequestHost fails when a bound credential would authenticate a request to a host other than the bound origin
// or one of its authentication subdomains.
func (o *oAuth2Authenticator) checkRequestHost(request *http.Request) error {
	if o.boundOrigin == "" || request == nil {
		return nil
	}
	if machinecredential.IsOriginHost(o.boundOrigin, request.URL, o.config.GetStringSlice(configuration.AUTHENTICATION_SUBDOMAINS)) {
		return nil
	}
	host := ""
	if request.URL != nil {
		host = request.URL.Host
	}
	return &machinecredential.AuthenticationError{Err: snyk.NewUnauthorisedError(fmt.Sprintf(
		"This machine is enrolled for %s. The machine credential is not sent to %s.", o.boundOrigin, host))}
}

// loadToken reads the cached token, dropping one that acceptsCachedToken refuses.
func (o *oAuth2Authenticator) loadToken() (*oauth2.Token, error) {
	token, err := GetOAuthTokenFromKey(o.config, o.tokenKey)
	if err != nil || !o.acceptsCachedToken(token) {
		return nil, err
	}
	return token, nil
}

// acceptsCachedToken reports whether a cached token may be reused. The user scope and the system scope machine
// credentials cache their tokens under one key, so a machine token is reused only when it was issued to this client,
// and for a bound credential only when it was also issued for the bound origin.
func (o *oAuth2Authenticator) acceptsCachedToken(token *oauth2.Token) bool {
	if o.assertionProvider == nil || token == nil {
		return true
	}
	payload, err := decodeTokenPayload(token.AccessToken)
	if err != nil {
		return false
	}
	var client struct {
		Azp string `json:"azp"`
	}
	if json.Unmarshal(payload, &client) != nil || client.Azp != o.assertionClientID {
		return false
	}
	if o.boundOrigin == "" {
		return true
	}
	audience, err := audienceFromPayload(payload)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(audience, func(aud string) bool {
		canonical, err := machinecredential.CanonicalOrigin(aud)
		return err == nil && canonical == o.boundOrigin
	})
}
