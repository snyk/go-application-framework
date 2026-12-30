package api

import (
	"net/url"
	"path"
	"strings"
)

// origin is the comparable form of a URL, built the same way for the request URL and the configured base URL.
type origin struct {
	scheme, host, port, path string
	portExplicit             bool
}

func parseOrigin(u *url.URL) origin {
	port := u.Port()
	// Dot segments are resolved because the server does the same, so "/code/../admin" is "/admin" there.
	p := ""
	if u.Path != "" {
		p = strings.TrimSuffix(path.Clean(u.Path), "/")
	}
	o := origin{
		scheme:       u.Scheme,
		host:         strings.TrimSuffix(u.Hostname(), "."),
		port:         port,
		path:         p,
		portExplicit: port != "",
	}
	if !o.portExplicit {
		switch u.Scheme {
		case "http":
			o.port = "80"
		case "https":
			o.port = "443"
		}
	}
	return o
}

// MatchesOrigin reports whether the request URL u has the scheme and host of the configured URL base, and no userinfo.
// u is untrusted input. base is the trusted URL from configuration, and its missing port acts as a wildcard.
// Hosts are case-sensitive on purpose, so the check cannot disagree with the dialer. One trailing dot is ignored on both sides.
// A base without a port matches any port; an explicit base port, even a default one, must equal the effective port of u.
func MatchesOrigin(u, base *url.URL) bool {
	if u.User != nil {
		return false
	}
	o, b := parseOrigin(u), parseOrigin(base)
	return o.scheme == b.scheme && o.host == b.host && (!b.portExplicit || o.port == b.port)
}

// HasPathPrefix reports whether the path of the request URL u is the path of the configured URL base or lies below it on a segment boundary.
// u is untrusted input and base is the trusted URL from configuration, as in MatchesOrigin.
// It checks only the path, so callers must also call MatchesOrigin. One trailing slash is trimmed on both sides; a base without a path matches any path.
func HasPathPrefix(u, base *url.URL) bool {
	o, b := parseOrigin(u), parseOrigin(base)
	return b.path == "" || o.path == b.path || strings.HasPrefix(o.path, b.path+"/")
}

// IsSubdomainOf reports whether host is below domain on DNS-label boundaries, with at least one extra label.
// host is a bare hostname such as "api.eu.snyk.io", without scheme, port or path (url.URL.Hostname gives one).
// domain is a bare domain such as "snyk.io". Both are lowercased, and the domain is also trimmed of surrounding space.
// A trailing dot on host is not ignored, so callers that want that must trim it first.
func IsSubdomainOf(host, domain string) bool {
	host = strings.ToLower(host)
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return false
	}
	hostLabels := strings.Split(host, ".")
	domainLabels := strings.Split(domain, ".")
	if len(hostLabels) <= len(domainLabels) {
		return false
	}
	offset := len(hostLabels) - len(domainLabels)
	for i, label := range domainLabels {
		if hostLabels[offset+i] != label {
			return false
		}
	}
	return true
}
