package machinecredential

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWindowsSystemBaseDir(t *testing.T) {
	for _, valid := range []string{`C:\ProgramData`, `D:/ProgramData`} {
		got, err := windowsSystemBaseDir(valid)
		require.NoError(t, err, valid)
		assert.Equal(t, filepath.Join(valid, "Snyk"), got)
	}
	for _, bad := range []string{"", "ProgramData", `\\server\share`, "//server/share", `\/server\share`, `/\server\share`, "C:\\ProgramData\x00"} {
		_, err := windowsSystemBaseDir(bad)
		assert.Error(t, err, bad)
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
	default:
		assert.Equal(t, "/etc/snyk", got)
	}
}

func TestSystemFilePath(t *testing.T) {
	base := t.TempDir()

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

	for _, badProfile := range []string{"Work", "bad name", "../escape", "a/b", "..", "a.b"} {
		_, err := SystemFilePath(base, badProfile)
		assert.Error(t, err, "profile %q should be rejected", badProfile)
	}

	for _, badBase := range []string{"", ".", "relative/dir", `\\server\share`, "//server/share", `\/server\share`, `/\server\share`, filepath.Join(base, "bad\x00dir")} {
		_, err := SystemFilePath(badBase, "")
		assert.Error(t, err, "baseDir %q should be rejected", badBase)
	}
}
