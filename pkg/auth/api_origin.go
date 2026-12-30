package auth

import "github.com/snyk/go-application-framework/internal/api"

// CanonicalAPIOrigin returns the scheme, host and port of the canonical API URL of rawURL, the form in which a machine
// credential stores the origin it is bound to. It applies the API URL rules of the API_URL configuration first, so
// https://app.snyk.io/ gives https://api.snyk.io. It returns an error for a URL that is not http(s), has no host,
// carries user info or has an invalid port.
func CanonicalAPIOrigin(rawURL string) (string, error) {
	return api.GetCanonicalApiOrigin(rawURL)
}
