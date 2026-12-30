package udshttp

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"
)

// NewClient returns an HTTP client that dials the given Unix domain socket.
// Requests should use http://unix/... as the URL host; see Get.
func NewClient(socketPath string) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socketPath)
			},
		},
	}
}

// Get performs GET path against the daemon on socketPath and returns the
// response. The caller must close resp.Body.
func Get(ctx context.Context, socketPath, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix"+path, nil)
	if err != nil {
		return nil, fmt.Errorf("building request: %w", err)
	}
	return NewClient(socketPath).Do(req)
}
