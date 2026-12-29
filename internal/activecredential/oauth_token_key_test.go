package activecredential_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/snyk/go-application-framework/internal/activecredential"
	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

func machineCredentialValue(t *testing.T) string {
	t.Helper()
	key, err := machineenrollment.GenerateKey()
	require.NoError(t, err)
	scratch := configuration.NewWithOpts()
	require.NoError(t, machinecredential.Publish(scratch, machinecredential.Credential{ClientID: "client-1", Key: key}))
	return scratch.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
}

func oauthTokenValue(t *testing.T, accessToken string) string {
	t.Helper()
	value, err := json.Marshal(&oauth2.Token{AccessToken: accessToken, TokenType: "bearer", Expiry: time.Now().Add(time.Hour).UTC()})
	require.NoError(t, err)
	return string(value)
}

func Test_OAuthTokenKey(t *testing.T) {
	machineCredential := machineCredentialValue(t)
	userToken := oauthTokenValue(t, "user-access-token")
	tests := []struct {
		name   string
		values map[string]any
		want   string
	}{
		{
			name: "machine active",
			values: map[string]any{
				machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: machineCredential,
				auth.CONFIG_KEY_MACHINE_TOKEN:                         oauthTokenValue(t, "machine-access-token"),
			},
			want: auth.CONFIG_KEY_MACHINE_TOKEN,
		},
		{
			name: "machine credential and a user token: the user token wins",
			values: map[string]any{
				machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: machineCredential,
				auth.CONFIG_KEY_OAUTH_TOKEN:                           userToken,
			},
			want: auth.CONFIG_KEY_OAUTH_TOKEN,
		},
		{
			name:   "user active",
			values: map[string]any{auth.CONFIG_KEY_OAUTH_TOKEN: userToken},
			want:   auth.CONFIG_KEY_OAUTH_TOKEN,
		},
		{
			name:   "no credential",
			values: map[string]any{},
			want:   auth.CONFIG_KEY_OAUTH_TOKEN,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := configuration.NewWithOpts()
			require.NoError(t, auth.RegisterActiveCredential(config))
			config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)
			for key, value := range tt.values {
				config.Set(key, value)
			}

			assert.Equal(t, tt.want, activecredential.OAuthTokenKey(config))
		})
	}
}
