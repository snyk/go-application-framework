package api

import (
	"errors"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const (
	API_PREFIX   string = "api"
	appPattern   string = "^app\\."
	apiPattern   string = "^api\\."
	apiPrefixDot string = API_PREFIX + "."
	appPrefix    string = "app"
)

var (
	apiRegexp = regexp.MustCompile(apiPattern)
	appRegexp = regexp.MustCompile(appPattern)
)

func isImmutableHost(host string) bool {
	knownHostNames := map[string]bool{
		"localhost": true,
		"stella":    true,
	}

	// get rid of port
	portlessHost := strings.Split(host, ":")[0]

	if knownHostNames[portlessHost] {
		return true
	}

	// ipv6 hosts must start with "["
	if strings.HasPrefix(host, "[") {
		return true
	}

	_, _, err := net.ParseCIDR(portlessHost + "/24")
	return err == nil
}

func GetCanonicalApiUrlFromString(userDefinedUrl string) (string, error) {
	result := ""
	url, err := url.Parse(strings.TrimSpace(userDefinedUrl))
	if err != nil {
		return result, err
	}

	return GetCanonicalApiUrl(*url)
}

func GetCanonicalApiAsUrl(url url.URL) (url.URL, error) {
	url.Host = canonicalHost(url)

	// for localhost we don't change the host, since there are no subdomains
	if isImmutableHost(url.Host) {
		url.Path = strings.Replace(url.Path, "/v1", "", 1)
	} else {
		url.Host = appRegexp.ReplaceAllString(url.Host, apiPrefixDot)

		if !apiRegexp.MatchString(url.Host) {
			url.Host = apiPrefixDot + url.Host
		}

		// clean path and fragment
		url.Path = ""
		url.Fragment = ""
		url.RawQuery = ""
	}

	return url, nil
}

func GetCanonicalApiUrl(url url.URL) (string, error) {
	result, err := GetCanonicalApiAsUrl(url)
	if err != nil {
		return "", err
	}

	return result.String(), nil
}

// canonicalHost lowercases the host of u and drops an empty or default port. A port too large to be one is kept.
func canonicalHost(u url.URL) string {
	port := u.Port()
	host := strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(u.Host), port), ":")
	if n, err := strconv.ParseUint(port, 10, 16); err == nil {
		port = strconv.FormatUint(n, 10)
	}
	if port == "" || (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		return host
	}
	return host + ":" + port
}

// GetCanonicalApiOrigin returns the scheme, host and port of the canonical API URL of rawURL. Unlike
// GetCanonicalApiUrl it rejects a URL that is not http(s), has no host, carries user info or has an invalid port.
func GetCanonicalApiOrigin(rawURL string) (string, error) {
	invalid := errors.New("API URL must be a valid http(s) URL")
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", invalid
	}
	canonical, err := GetCanonicalApiAsUrl(*u)
	if err != nil {
		return "", invalid
	}
	if port := canonical.Port(); port != "" {
		if n, parseErr := strconv.ParseUint(port, 10, 16); parseErr != nil || n == 0 {
			return "", invalid
		}
	}
	return (&url.URL{Scheme: canonical.Scheme, Host: canonical.Host}).String(), nil
}

func DeriveAppUrl(canonicalUrl string) (string, error) {
	return DeriveSubdomainUrl(canonicalUrl, appPrefix)
}

func DeriveSubdomainUrl(canonicalUrl string, subdomain string) (string, error) {
	result := ""
	url, err := url.Parse(canonicalUrl)
	if err != nil {
		return result, err
	}

	url.Host = apiRegexp.ReplaceAllString(url.Host, subdomain+".")

	result = url.String()
	return result, nil
}
