package machinecredential

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/snyk/error-catalog-golang-public/cli"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/configuration"
)

func TestUnixSystemBaseDir(t *testing.T) {
	assert.Equal(t, "/Library/Application Support/Snyk", unixSystemBaseDir("darwin"))
	assert.Equal(t, "/etc/snyk", unixSystemBaseDir("linux"))
	assert.Equal(t, "/etc/snyk", unixSystemBaseDir("freebsd"))
}

func TestWindowsSystemBaseDir(t *testing.T) {
	for _, valid := range []string{`C:\ProgramData`, `D:/ProgramData`} {
		got, err := windowsSystemBaseDir(valid)
		require.NoError(t, err, valid)
		assert.Equal(t, filepath.Join(valid, "Snyk"), got)
	}
	for _, bad := range []string{"", "ProgramData", `\\server\share`, "//server/share", `\/server\share`, `/\server\share`, "C:\\ProgramData\x00"} {
		got, err := windowsSystemBaseDir(bad)
		require.Error(t, err, bad)
		assert.Empty(t, got, bad)
		assert.Contains(t, err.Error(), "ProgramData", bad)
	}
}

func TestSystemBaseDir_CurrentOS(t *testing.T) {
	got, err := SystemBaseDir()
	require.NoError(t, err)
	switch runtime.GOOS {
	case "darwin":
		assert.Equal(t, "/Library/Application Support/Snyk", got)
	case "windows":
		assert.True(t, isWindowsDrivePath(got))
		assert.Equal(t, "Snyk", filepath.Base(got))
	default:
		assert.Equal(t, "/etc/snyk", got)
	}
}

func TestSystemFilePath(t *testing.T) {
	base := t.TempDir()
	codeInvalidName := cli.NewInvalidConfigProfileNameError("").ErrorCode

	for _, tc := range []struct {
		profile string
		want    string
	}{
		{profile: "", want: filepath.Join(base, "snyk.json")},
		{profile: "default", want: filepath.Join(base, "snyk.json")},
		{profile: "work", want: filepath.Join(base, "snyk_profiles", "work.json")},
		{profile: "a_b-1", want: filepath.Join(base, "snyk_profiles", "a_b-1.json")},
	} {
		got, err := SystemFilePath(base, tc.profile)
		require.NoError(t, err, tc.profile)
		assert.Equal(t, tc.want, got)
	}

	for _, badProfile := range []string{
		"Work", "bad name", "../escape", "a/b", "..", "a.b",
		"con", "prn", "aux", "nul", "com1", "com9", "lpt1", "lpt9",
	} {
		got, err := SystemFilePath(base, badProfile)
		require.Error(t, err, "profile %q should be rejected", badProfile)
		assert.Empty(t, got, badProfile)
		var catalogErr snyk_errors.Error
		require.ErrorAs(t, err, &catalogErr, badProfile)
		assert.Equal(t, codeInvalidName, catalogErr.ErrorCode, badProfile)
	}

	for _, badBase := range []string{"", ".", "relative/dir", `\\server\share`, "//server/share", `\/server\share`, `/\server\share`, filepath.Join(base, "bad\x00dir")} {
		got, err := SystemFilePath(badBase, "")
		require.Error(t, err, "baseDir %q should be rejected", badBase)
		assert.Empty(t, got, badBase)
		assert.Contains(t, err.Error(), "system configuration directory", badBase)
	}
}

func TestSystemScopeEnabled(t *testing.T) {
	assert.False(t, SystemScopeEnabled(nil))

	cfg := configuration.NewInMemory()
	assert.False(t, SystemScopeEnabled(cfg))

	cfg.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
	assert.True(t, SystemScopeEnabled(cfg))

	t.Run("env_var_opt_in_with_internal_prefix", func(t *testing.T) {
		t.Setenv("INTERNAL_MANAGED_MODE_SYSTEM_SCOPE_ENABLED", "true")
		envCfg := configuration.NewWithOpts(configuration.WithSupportedEnvVarPrefixes("snyk_", "internal_"))
		assert.True(t, SystemScopeEnabled(envCfg))
	})
}
