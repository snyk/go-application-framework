package configuration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_WorkingDirConfigFile_ConfigstoreFileMissing(t *testing.T) {
	isolateHome(t)
	workingDir := enterTempCWD(t)
	writeSnykJSON(t, workingDir)

	assert.Empty(t, WorkingDirConfigFile(snykConfig()), "the working directory file is read, so it is not ignored")
}

func Test_WorkingDirConfigFile_HomeDirectoryUnset(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	workingDir := enterTempCWD(t)
	writeSnykJSON(t, workingDir)

	assert.Equal(t, filepath.Join(workingDir, "snyk.json"), WorkingDirConfigFile(snykConfig()))
}

func Test_WorkingDirConfigFile_ConfigstoreFileExists(t *testing.T) {
	isolateHome(t)
	writeSnykJSON(t, setupConfigstoreDir(t))
	workingDir := enterTempCWD(t)
	writeSnykJSON(t, workingDir)

	assert.Equal(t, filepath.Join(workingDir, "snyk.json"), WorkingDirConfigFile(snykConfig()))
}

func Test_WorkingDirConfigFile(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T) (config Configuration, want string)
	}{
		{
			name: "no working-directory file",
			setup: func(t *testing.T) (Configuration, string) {
				t.Helper()
				enterTempCWD(t)
				return snykConfig(), ""
			},
		},
		{
			name: "working-directory file is a directory",
			setup: func(t *testing.T) (Configuration, string) {
				t.Helper()
				require.NoError(t, os.Mkdir(filepath.Join(enterTempCWD(t), "snyk.json"), 0o755))
				return snykConfig(), ""
			},
		},
		{
			name: "working directory is the configstore directory",
			setup: func(t *testing.T) (Configuration, string) {
				t.Helper()
				configStore := setupConfigstoreDir(t)
				writeSnykJSON(t, configStore)
				t.Chdir(configStore)
				return snykConfig(), ""
			},
		},
		{
			name: "follows the configured file name",
			setup: func(t *testing.T) (Configuration, string) {
				t.Helper()
				workingDir := enterTempCWD(t)
				writeSnykJSON(t, workingDir)
				other := filepath.Join(workingDir, "other.json")
				require.NoError(t, os.WriteFile(other, []byte(workingDirSnykJSON), 0o644))
				require.NoError(t, os.WriteFile(filepath.Join(setupConfigstoreDir(t), "other.json"), []byte(`{}`), 0o600))
				return NewWithOpts(WithFiles("other")), other
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			config, want := tc.setup(t)

			assert.Equal(t, want, WorkingDirConfigFile(config))
		})
	}
}

func Test_WorkingDirConfigFileWarning_ConfigstoreFileMissing(t *testing.T) {
	isolateHome(t)
	workingDir := enterTempCWD(t)
	writeSnykJSON(t, workingDir)

	warning := WorkingDirConfigFileWarning(snykConfig())
	assert.Contains(t, warning, filepath.Join(workingDir, "snyk.json")+" is read from the working directory")
	assert.Contains(t, warning, "deprecated")
	assert.Contains(t, warning, "SNYK_CONFIG_FILE")
	assert.NotContains(t, warning, "ignored", "the file is read, so the warning must not say it is ignored")
}

func Test_WorkingDirConfigFileWarning_HomeDirectoryUnset(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	workingDir := enterTempCWD(t)
	writeSnykJSON(t, workingDir)

	warning := WorkingDirConfigFileWarning(snykConfig())
	assert.Contains(t, warning, filepath.Join(workingDir, "snyk.json")+" is not read")
	assert.Contains(t, warning, "SNYK_CONFIG_FILE")
}

func Test_WorkingDirConfigFileWarning_HomeDirectoryRelative(t *testing.T) {
	t.Setenv("HOME", "relative-home")
	t.Setenv("USERPROFILE", "relative-home")
	workingDir := enterTempCWD(t)
	writeSnykJSON(t, workingDir)

	assert.NotEmpty(t, WorkingDirConfigFileWarning(snykConfig()))
}

func Test_WorkingDirConfigFileWarning_ConfigstoreFileIsADirectory(t *testing.T) {
	isolateHome(t)
	require.NoError(t, os.MkdirAll(filepath.Join(setupConfigstoreDir(t), "snyk.json"), 0o755))
	workingDir := enterTempCWD(t)
	writeSnykJSON(t, workingDir)

	assert.NotEmpty(t, WorkingDirConfigFileWarning(snykConfig()))
}

func Test_WorkingDirConfigFileWarning_NoneWhenTheConfigstoreFileExists(t *testing.T) {
	isolateHome(t)
	writeSnykJSON(t, setupConfigstoreDir(t))
	workingDir := enterTempCWD(t)
	writeSnykJSON(t, workingDir)

	assert.Empty(t, WorkingDirConfigFileWarning(snykConfig()))
}

func Test_WorkingDirConfigFileWarning_NoneWhenTheConfigstoreFileIsUnreadable(t *testing.T) {
	isolateHome(t)
	store := setupConfigstoreDir(t)
	writeSnykJSON(t, store)
	require.NoError(t, os.Chmod(filepath.Join(store, "snyk.json"), 0o000))
	workingDir := enterTempCWD(t)
	writeSnykJSON(t, workingDir)

	assert.Empty(t, WorkingDirConfigFileWarning(snykConfig()))
}

func Test_WorkingDirConfigFileWarning_NoneWithoutAWorkingDirectoryFile(t *testing.T) {
	isolateHome(t)
	enterTempCWD(t)

	assert.Empty(t, WorkingDirConfigFileWarning(snykConfig()))
}

func Test_WorkingDirConfigFileWarning_NoneWhenTheWorkingDirectoryFileIsADirectory(t *testing.T) {
	isolateHome(t)
	workingDir := enterTempCWD(t)
	require.NoError(t, os.Mkdir(filepath.Join(workingDir, "snyk.json"), 0o755))

	assert.Empty(t, WorkingDirConfigFileWarning(snykConfig()))
}

func Test_WorkingDirConfigFileWarning_NoneInTheConfigstoreDirectory(t *testing.T) {
	isolateHome(t)
	configStore := setupConfigstoreDir(t)
	writeSnykJSON(t, configStore)
	t.Chdir(configStore)

	assert.Empty(t, WorkingDirConfigFileWarning(snykConfig()))
}

func Test_WorkingDirConfigFileWarning_FollowsTheConfigurationFileName(t *testing.T) {
	isolateHome(t)
	workingDir := enterTempCWD(t)
	require.NoError(t, os.WriteFile(filepath.Join(workingDir, "other.json"), []byte(workingDirSnykJSON), 0o644))

	assert.Contains(t, WorkingDirConfigFileWarning(NewWithOpts(WithFiles("other"))), filepath.Join(workingDir, "other.json"))
}

func Test_WorkingDirConfigFileWarning_NoneForAFileOfAnotherName(t *testing.T) {
	isolateHome(t)
	workingDir := enterTempCWD(t)
	writeSnykJSON(t, workingDir)

	assert.Empty(t, WorkingDirConfigFileWarning(NewWithOpts(WithFiles("other"))))
}

func Test_WorkingDirConfigFileWarning_ClonedConfiguration(t *testing.T) {
	isolateHome(t)
	workingDir := enterTempCWD(t)
	writeSnykJSON(t, workingDir)

	assert.NotEmpty(t, WorkingDirConfigFileWarning(snykConfig().Clone()))
}

func Test_WorkingDirConfigFileWarning_NoneForAClonedConfigurationWhenTheConfigstoreFileExists(t *testing.T) {
	isolateHome(t)
	writeSnykJSON(t, setupConfigstoreDir(t))
	workingDir := enterTempCWD(t)
	writeSnykJSON(t, workingDir)

	assert.Empty(t, WorkingDirConfigFileWarning(snykConfig().Clone()))
}

func Test_WorkingDirConfigFileWarning_NoneForTheEmptyNameOfAClone(t *testing.T) {
	isolateHome(t)
	workingDir := enterTempCWD(t)
	require.NoError(t, os.WriteFile(filepath.Join(workingDir, ".json"), []byte(workingDirSnykJSON), 0o644))

	assert.Empty(t, WorkingDirConfigFileWarning(snykConfig().Clone()))
}

func Test_WorkingDirConfigFileWarning_NoneForAPinnedConfiguration(t *testing.T) {
	isolateHome(t)
	workingDir := enterTempCWD(t)
	writeSnykJSON(t, workingDir)
	pinned := NewWithOpts(WithPinnedFile(filepath.Join(t.TempDir(), "snyk.json")))

	assert.Empty(t, WorkingDirConfigFileWarning(pinned))
	assert.Empty(t, WorkingDirConfigFileWarning(pinned.Clone()))
}

func Test_WorkingDirConfigFileWarning_NoneForAnInMemoryConfiguration(t *testing.T) {
	isolateHome(t)
	workingDir := enterTempCWD(t)
	writeSnykJSON(t, workingDir)

	assert.Empty(t, WorkingDirConfigFileWarning(NewInMemory()))
}

func snykConfig() Configuration {
	return NewWithOpts(WithFiles("snyk"))
}

// enterTempCWD makes a new temporary directory the working directory and returns it as the operating system reports it,
// which can differ from t.TempDir on macOS.
func enterTempCWD(t *testing.T) string {
	t.Helper()
	t.Chdir(t.TempDir())
	dir, err := os.Getwd()
	require.NoError(t, err)
	return dir
}

func setupConfigstoreDir(t *testing.T) string {
	t.Helper()
	dir, err := basePath()
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(dir, 0o755))
	return dir
}

func writeSnykJSON(t *testing.T, dir string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "snyk.json"), []byte(workingDirSnykJSON), 0o644))
}
