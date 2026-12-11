package oidctoken

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const requestSecret = "request-secret-0123456789"

func env(values map[string]string) LookupEnv {
	return func(key string) (string, bool) {
		v, ok := values[key]
		return v, ok
	}
}

func TestFetchFromGitHubActions(t *testing.T) {
	var got *http.Request
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		_, _ = w.Write([]byte(`{"count":1,"value":"jwt.from.github"}`)) //nolint:errcheck // test server
	}))
	defer ts.Close()

	token, err := Fetch(context.Background(), ts.Client(), env(map[string]string{
		githubRequestURLEnv:   ts.URL + "/token?api-version=2.0",
		githubRequestTokenEnv: requestSecret,
	}), "https://api.example.com/hidden/machines/enrollments")

	require.NoError(t, err)
	assert.Equal(t, "jwt.from.github", token)
	assert.Equal(t, "Bearer "+requestSecret, got.Header.Get("Authorization"))
	assert.Equal(t, "application/json; api-version=2.0", got.Header.Get("Accept"))
	assert.Equal(t, "2.0", got.URL.Query().Get("api-version"), "the query of the URL is kept")
	assert.Equal(t, "https://api.example.com/hidden/machines/enrollments", got.URL.Query().Get("audience"))
	assert.Contains(t, got.URL.RawQuery, "audience=https%3A%2F%2Fapi.example.com%2Fhidden%2Fmachines%2Fenrollments", "the audience is escaped")
}

func TestFetchFromGitHubActionsURLWithoutQuery(t *testing.T) {
	var rawQuery string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawQuery = r.URL.RawQuery
		_, _ = w.Write([]byte(`{"value":"a.b.c"}`)) //nolint:errcheck // test server
	}))
	defer ts.Close()

	_, err := Fetch(context.Background(), ts.Client(), env(map[string]string{githubRequestURLEnv: ts.URL, githubRequestTokenEnv: requestSecret}), "a b")

	require.NoError(t, err)
	assert.Equal(t, "audience=a+b", rawQuery)
}

func TestFetchWithoutAProvider(t *testing.T) {
	for name, values := range map[string]map[string]string{
		"nothing":            {},
		"url only":           {githubRequestURLEnv: "https://example.com"},
		"request token only": {githubRequestTokenEnv: requestSecret},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Fetch(context.Background(), http.DefaultClient, env(values), "aud")

			require.ErrorIs(t, err, ErrNoProvider)
			assert.Contains(t, err.Error(), "id-token: write")
			assert.Contains(t, err.Error(), "--token")
		})
	}
}

func TestFetchFailuresNeverRevealSecrets(t *testing.T) {
	write := func(w http.ResponseWriter, body string) {
		_, err := w.Write([]byte(body))
		assert.NoError(t, err)
	}
	for name, handler := range map[string]http.HandlerFunc{
		"status": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			write(w, "body-secret-token")
		},
		"bad json":    func(w http.ResponseWriter, _ *http.Request) { write(w, "body-secret-token") },
		"empty value": func(w http.ResponseWriter, _ *http.Request) { write(w, `{"value":""}`) },
	} {
		t.Run(name, func(t *testing.T) {
			ts := httptest.NewServer(handler)
			defer ts.Close()

			_, err := Fetch(context.Background(), ts.Client(), env(map[string]string{githubRequestURLEnv: ts.URL, githubRequestTokenEnv: requestSecret}), "aud")

			require.Error(t, err)
			assert.Contains(t, err.Error(), "GitHub Actions")
			assert.NotContains(t, err.Error(), "body-secret-token")
			assert.NotContains(t, err.Error(), requestSecret)
		})
	}
}

func TestFetchBoundsTheResponse(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"value":"` + strings.Repeat("a", 2*maxResponseBodySize) + `"}`)) //nolint:errcheck // test server
	}))
	defer ts.Close()

	_, err := Fetch(context.Background(), ts.Client(), env(map[string]string{githubRequestURLEnv: ts.URL, githubRequestTokenEnv: requestSecret}), "aud")

	assert.Error(t, err)
}

func TestFetchRejectsAnInvalidRequestURL(t *testing.T) {
	_, err := Fetch(context.Background(), http.DefaultClient, env(map[string]string{githubRequestURLEnv: "file:///etc/passwd", githubRequestTokenEnv: requestSecret}), "aud")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid")
}
