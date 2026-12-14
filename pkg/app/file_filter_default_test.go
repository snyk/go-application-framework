package app

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/configtest"
	"github.com/snyk/go-application-framework/pkg/configuration"
	pkg_utils "github.com/snyk/go-application-framework/pkg/utils"
)

func Test_CreateAppEngine_fileFilterGitSemanticsDefault(t *testing.T) {
	configtest.IsolateEnvironmentForTest(t, "INTERNAL_SNYK_FILE_FILTER_GIT_SEMANTICS_ENABLED")

	cases := []struct {
		name  string
		value *bool
		want  bool
	}{
		{name: "unset is off", value: nil, want: false},
		{name: "set to false is off", value: new(false), want: false},
		{name: "set to true is on", value: new(true), want: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			engine := CreateAppEngineWithOptions(
				WithConfiguration(configuration.NewWithOpts()),
				WithLogger(log.New(io.Discard, "", 0)),
			)
			require.NoError(t, engine.Init())

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			}))
			t.Cleanup(srv.Close)

			config := engine.GetConfiguration().Clone()
			config.Set(configuration.API_URL, srv.URL)
			if tc.value != nil {
				config.Set(pkg_utils.FF_FILE_FILTER_GIT_SEMANTICS, *tc.value)
			}
			assert.Equal(t, tc.want, config.GetBool(pkg_utils.FF_FILE_FILTER_GIT_SEMANTICS))
		})
	}
}
