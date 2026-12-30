package auth_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/auth"
)

func Test_CanonicalAPIOrigin(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"https://api.snyk.io", "https://api.snyk.io"},
		{"https://app.snyk.io/", "https://api.snyk.io"},
		{"HTTPS://API.EU.SNYK.IO:443/v1", "https://api.eu.snyk.io"},
		{" https://api.snyk.io/rest ", "https://api.snyk.io"},
		{"http://localhost:8080/", "http://localhost:8080"},
		{"http://127.0.0.1:9000/api/", "http://127.0.0.1:9000"},
	} {
		t.Run(tc.in, func(t *testing.T) {
			got, err := auth.CanonicalAPIOrigin(tc.in)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func Test_CanonicalAPIOrigin_RejectsInvalidURLs(t *testing.T) {
	for _, in := range []string{"", "api.snyk.io", "ftp://api.snyk.io", "https://user:secret@api.snyk.io", "http://localhost:0", "https://"} {
		t.Run(in, func(t *testing.T) {
			got, err := auth.CanonicalAPIOrigin(in)
			require.Error(t, err)
			assert.Empty(t, got)
		})
	}
}
