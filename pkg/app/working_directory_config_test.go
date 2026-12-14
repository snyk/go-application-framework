package app

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/configtest"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

func Test_WorkingDirectorySnykJSON_IsReadByTheAppEngine(t *testing.T) {
	configtest.IsolateEnvironmentForTest(t, "SNYK_CONFIG_PROFILE_DIR")
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	cwd := t.TempDir()
	t.Chdir(cwd)
	require.NoError(t, os.WriteFile(filepath.Join(cwd, "snyk.json"), []byte(`{"working_dir_key":"working-dir-value"}`), 0o600))

	engine := CreateAppEngineWithOptions(WithConfiguration(configuration.New()), WithLogger(log.New(io.Discard, "", 0)))
	require.NoError(t, engine.Init())

	assert.Equal(t, "working-dir-value", engine.GetConfiguration().GetString("working_dir_key"))
}
